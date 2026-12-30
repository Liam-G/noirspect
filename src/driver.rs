//! Load a Nargo workspace through the compiler's own crates and produce the
//! optimized SSA of every function the analysis should start from.
//!
//! Loading happens in two steps. *Planning* checks each package and decides
//! the entry points; it is cheap and deterministic. *Lowering* runs the
//! compiler's SSA pipeline for each entry, which can take minutes on large
//! circuits. With a [`Worker`], lowering runs in child processes so a single
//! slow entry can be abandoned after a time budget instead of stalling the run.

use crate::changes::{Changes, source_dir};
use fm::FileManager;
use nargo::package::Package;
use nargo::workspace::Workspace;
use nargo::{insert_all_files_for_workspace_into_file_manager, parse_all, prepare_package};
use nargo_toml::{PackageSelection, get_package_manifest, resolve_workspace_from_toml};
use noirc_driver::{CompileOptions, NOIR_ARTIFACT_VERSION_STRING, check_crate};
use noirc_errors::CustomDiagnostic;
use noirc_evaluator::ssa::ir::function::Function as SsaFunction;
use noirc_evaluator::ssa::ir::map::Id;
use noirc_evaluator::ssa::ssa_gen::generate_ssa;
use noirc_evaluator::ssa::{SsaBuilder, SsaEvaluatorOptions, SsaLogging, primary_passes};
use noirc_frontend::Type;
use noirc_frontend::graph::CrateId;
use noirc_frontend::hir::printer::{crate_to_module, items};
use noirc_frontend::hir::{CheckedContext, Context, ParsedFiles};
use noirc_frontend::monomorphization::monomorphize;
use noirc_frontend::node_interner::FuncId;
use noirc_frontend::token::FunctionAttributeKind;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

type FunctionId = Id<SsaFunction>;

/// Which functions become analysis entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryMode {
    /// `main` for binaries; every function and generic instantiation for libraries.
    Auto,
    /// Only `main` (binary packages).
    Main,
    /// `main` plus every function and generic instantiation, in every package.
    All,
}

impl EntryMode {
    pub fn as_arg(self) -> &'static str {
        match self {
            EntryMode::Auto => "auto",
            EntryMode::Main => "main",
            EntryMode::All => "all",
        }
    }
}

pub struct EntrySsa {
    pub name: String,
    pub is_main: bool,
    pub ssa: Result<String, String>,
}

pub struct PackageSsa {
    pub name: String,
    pub root: PathBuf,
    pub entries: Vec<EntrySsa>,
    /// Entry points skipped because of `--function` or `--filter`.
    pub entries_filtered: usize,
    /// Source files of this package (not dependencies).
    pub sources: Vec<SourceFile>,
    /// Report only findings that involve these files (`display` paths).
    pub only_files: Option<BTreeSet<String>>,
    /// Not looked at: `--only-file` and `--changed-since` select other packages.
    pub skipped: bool,
}

pub struct SourceFile {
    /// The name the compiler prints in SSA locations.
    pub name: String,
    /// The path relative to the workspace root, used in reports.
    pub display: String,
    pub text: String,
}

pub struct WorkspaceSsa {
    pub root: PathBuf,
    pub packages: Vec<PackageSsa>,
    /// Things the user should know that are neither findings nor errors.
    pub warnings: Vec<String>,
}

/// Lower entries in child processes running `exe __lower …`, with a time budget per entry.
#[derive(Debug, Clone)]
pub struct Worker {
    pub exe: PathBuf,
    pub timeout: Duration,
    /// Worker processes to run at once.
    pub jobs: usize,
}

pub struct LoadOptions<'a> {
    pub program_dir: &'a Path,
    pub package: Option<&'a str>,
    pub workspace: bool,
    pub entry: EntryMode,
    pub function_filter: Option<&'a str>,
    /// Substring or glob patterns matching entry point names or `package::entry` paths.
    pub filter: &'a [String],
    /// Report only findings that involve these source files (empty = all files).
    pub only_files: &'a [PathBuf],
    /// Analyze only the packages these changes can affect.
    pub changes: Option<&'a Changes>,
    pub worker: Option<Worker>,
}

/// Substring or glob (`*`, `?`) match against an entry point name.
pub fn matches_filter_pattern(pattern: &str, text: &str) -> bool {
    if pattern.contains('*') || pattern.contains('?') {
        glob_match(pattern, text)
    } else {
        text.contains(pattern)
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The files named by `--only-file`, and whether each of them selected something.
struct OnlyFiles<'a> {
    /// Each path as given, with the files it can mean.
    paths: Vec<(&'a PathBuf, Vec<PathBuf>)>,
    used: BTreeSet<usize>,
}

impl<'a> OnlyFiles<'a> {
    /// Paths are relative to the working directory, the workspace or `program_dir`.
    fn new(paths: &'a [PathBuf], workspace_root: &Path, program_dir: &Path) -> Self {
        let candidates = |path: &PathBuf| {
            [
                path.clone(),
                workspace_root.join(path),
                program_dir.join(path),
            ]
            .iter()
            .filter_map(|p| p.canonicalize().ok())
            .collect()
        };
        OnlyFiles {
            paths: paths.iter().map(|p| (p, candidates(p))).collect(),
            used: BTreeSet::new(),
        }
    }

    /// Cheap check before the package is compiled.
    fn select(&self, package: &Package) -> bool {
        source_dir(package).is_some_and(|dir| {
            self.paths
                .iter()
                .flat_map(|(_, files)| files)
                .any(|f| f.starts_with(&dir))
        })
    }

    /// The `display` paths of the sources that were asked for.
    fn matching(&mut self, workspace_root: &Path, sources: &[SourceFile]) -> BTreeSet<String> {
        let mut matching = BTreeSet::new();
        for source in sources {
            let Ok(file) = workspace_root.join(&source.display).canonicalize() else {
                continue;
            };
            for (i, (_, files)) in self.paths.iter().enumerate() {
                if files.contains(&file) {
                    self.used.insert(i);
                    matching.insert(source.display.clone());
                }
            }
        }
        matching
    }

    /// A path that selects nothing would otherwise look like a clean result.
    fn check_all_used(&self) -> Result<(), String> {
        let unused: Vec<String> = self
            .paths
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.used.contains(i))
            .map(|(_, (path, _))| path.display().to_string())
            .collect();
        if unused.is_empty() {
            return Ok(());
        }
        Err(format!(
            "--only-file matches no source file of the analyzed packages: {} (give the path of a `.nr` file that a `mod` declaration reaches)",
            unused.join(", ")
        ))
    }
}

/// The compiler recurses deeply; give it a large stack whatever thread calls us.
const COMPILER_STACK_BYTES: usize = 256 * 1024 * 1024;

/// Run `f` on a thread with a compiler-sized stack and compiler panics silenced.
/// Panics on functions the compiler cannot lower are expected and reported as
/// skipped entries, so their messages stay off stderr.
fn on_compiler_thread<T: Send>(f: impl FnOnce() -> Result<T, String> + Send) -> Result<T, String> {
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(COMPILER_STACK_BYTES)
            .spawn_scoped(scope, f)
            .map_err(|e| format!("cannot start compiler thread: {e}"))?
            .join()
            .map_err(|_| "compiler thread panicked".to_string())?
    });
    std::panic::set_hook(previous_hook);
    result
}

pub fn load(options: &LoadOptions) -> Result<WorkspaceSsa, String> {
    on_compiler_thread(|| load_on_current_thread(options))
}

struct Loaded {
    workspace: Workspace,
    file_manager: Arc<FileManager>,
    parsed_files: Arc<ParsedFiles>,
}

impl Loaded {
    /// The source files of the workspace and its dependencies.
    fn source_paths(&self) -> Vec<PathBuf> {
        self.file_manager
            .as_file_map()
            .all_file_ids()
            .filter_map(|id| self.file_manager.path(*id))
            // The standard library is built in and has no file.
            .filter(|path| path.is_absolute())
            .map(Path::to_path_buf)
            .collect()
    }
}

fn load_workspace(program_dir: &Path, package: Option<&str>, all: bool) -> Result<Loaded, String> {
    let program_dir = program_dir
        .canonicalize()
        .map_err(|e| format!("cannot open {}: {e}", program_dir.display()))?;
    let toml_path = get_package_manifest(&program_dir).map_err(|e| e.to_string())?;
    let selection = match package {
        Some(name) => PackageSelection::Selected(
            name.parse()
                .map_err(|_| format!("invalid package name `{name}`"))?,
        ),
        None if all => PackageSelection::All,
        None => PackageSelection::DefaultOrAll,
    };
    let workspace = resolve_workspace_from_toml(
        &toml_path,
        selection,
        Some(NOIR_ARTIFACT_VERSION_STRING.to_string()),
    )
    .map_err(|e| e.to_string())?;
    let mut file_manager = workspace.new_file_manager();
    insert_all_files_for_workspace_into_file_manager(&workspace, &mut file_manager);
    let parsed_files = parse_all(&file_manager);
    Ok(Loaded {
        workspace,
        file_manager: Arc::new(file_manager),
        parsed_files: Arc::new(parsed_files),
    })
}

fn load_on_current_thread(options: &LoadOptions) -> Result<WorkspaceSsa, String> {
    let loaded = load_workspace(options.program_dir, options.package, options.workspace)?;
    let program_dir = options
        .program_dir
        .canonicalize()
        .unwrap_or_else(|_| options.program_dir.to_path_buf());
    let root = &loaded.workspace.root_dir;
    let affected = options
        .changes
        .map(|changes| changes.affected(&loaded.workspace, &loaded.source_paths()));
    let mut only_files = OnlyFiles::new(options.only_files, root, &program_dir);
    let mut packages = Vec::new();
    let mut unmatched: BTreeSet<&String> = options.filter.iter().collect();
    let mut planned_entries = 0;
    for package in &loaded.workspace {
        // A changed package is reported in full: a change in one file can
        // weaken a hint in another.
        let whole = match &affected {
            Some(affected) => affected.contains(&package.root_dir),
            None => options.only_files.is_empty(),
        };
        if !whole && !only_files.select(package) {
            packages.push(PackageSsa {
                name: package.name.to_string(),
                root: package.root_dir.clone(),
                entries: Vec::new(),
                entries_filtered: 0,
                sources: Vec::new(),
                only_files: None,
                skipped: true,
            });
            continue;
        }
        let planning = std::time::Instant::now();
        let mut prepared = PreparedPackage::new(&loaded, package)?;
        let planned = prepared.plan(options.entry, options.function_filter, options.filter);
        // A worker checks and plans the package again before its first entry,
        // which on large crates takes longer than one entry's budget.
        let startup = planning.elapsed() * 3 + Duration::from_secs(30);
        unmatched.retain(|pattern| !planned.matched_filters.contains(*pattern));
        planned_entries += planned.entries.len();
        // Every requested file is marked as found, also in a whole package.
        let sources = prepared.sources();
        let matching = only_files.matching(root, &sources);
        let entries = match &options.worker {
            _ if planned.entries.is_empty() => Vec::new(),
            None => planned
                .entries
                .iter()
                .map(|entry| prepared.lower_entry(entry))
                .collect(),
            Some(worker) => lower_in_workers(worker, options, package, &planned.entries, startup)
                .map_err(|e| format!("package `{}`: {e}", package.name))?,
        };
        packages.push(PackageSsa {
            name: package.name.to_string(),
            root: package.root_dir.clone(),
            entries,
            entries_filtered: planned.filtered,
            sources,
            only_files: (!whole).then_some(matching),
            skipped: false,
        });
    }
    only_files.check_all_used()?;
    let mut warnings = Vec::new();
    let selective = options.function_filter.is_some() || !options.filter.is_empty();
    if selective && (!unmatched.is_empty() || planned_entries == 0) {
        let message = unmatched_filters(options, &loaded.workspace, &unmatched);
        // An unchanged package may hold the entry points the pattern is for.
        if affected.is_some() && packages.iter().any(|p| p.skipped) {
            warnings.push(message);
        } else {
            return Err(message);
        }
    }
    Ok(WorkspaceSsa {
        root: root.clone(),
        packages,
        warnings,
    })
}

/// Why `--filter` or `--function` left nothing to analyze, for the error message.
fn unmatched_filters(
    options: &LoadOptions,
    workspace: &Workspace,
    unmatched: &BTreeSet<&String>,
) -> String {
    let mut message = if !unmatched.is_empty() {
        let patterns: Vec<String> = unmatched.iter().map(|p| format!("`{p}`")).collect();
        format!("--filter matches no entry point: {}", patterns.join(", "))
    } else if options.filter.is_empty() {
        let function = options.function_filter.unwrap_or_default();
        format!("--function matches no entry point: `{function}`")
    } else {
        "no entry point matches both --function and --filter".to_string()
    };
    if options.entry != EntryMode::All && workspace.into_iter().any(Package::is_binary) {
        message += "; binary packages start from `main` only, use --entry all to start from every function";
    }
    message
}

#[derive(Default)]
struct PlanResult {
    entries: Vec<PlannedEntry>,
    filtered: usize,
    /// The `--filter` patterns that match some entry point.
    matched_filters: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct PlannedEntry {
    pub name: String,
    pub is_main: bool,
    func: FuncId,
    /// Analyze this SSA function of `func`'s program as the entry point instead of `func`.
    instance: Option<FunctionId>,
}

struct PreparedPackage<'a> {
    loaded: &'a Loaded,
    package: &'a Package,
    context: CheckedContext,
    crate_id: CrateId,
    ssa_options: SsaEvaluatorOptions,
}

impl<'a> PreparedPackage<'a> {
    fn new(loaded: &'a Loaded, package: &'a Package) -> Result<Self, String> {
        let (context, crate_id) =
            prepare_package(&loaded.file_manager, &loaded.parsed_files, package);
        let compile_options = CompileOptions {
            silence_warnings: true,
            ..CompileOptions::default()
        };
        let (context, checked) = check_crate(context, crate_id, &compile_options);
        if let Err(errors) = checked {
            let errors: Vec<_> = errors.iter().filter(|d| d.is_error()).collect();
            return Err(format!(
                "package `{}` does not compile:\n{}",
                package.name,
                render_diagnostics(&errors, &loaded.file_manager)
            ));
        }
        let ssa_options =
            compile_options.as_ssa_options(loaded.workspace.package_build_path(package));
        Ok(PreparedPackage {
            loaded,
            package,
            context,
            crate_id,
            ssa_options,
        })
    }

    fn plan(
        &mut self,
        mode: EntryMode,
        function_filter: Option<&str>,
        filters: &[String],
    ) -> PlanResult {
        let mut out = PlanResult::default();
        let package = self.package.name.to_string();
        // Whether an entry point known by `names` is wanted.
        let wanted = |out: &mut PlanResult, names: &[&str]| {
            let matches_function = function_filter.is_none_or(|f| {
                names
                    .iter()
                    .any(|name| *name == f || name.ends_with(&format!("::{f}")))
            });
            let mut matches_filter = filters.is_empty();
            for pattern in filters {
                if names.iter().any(|name| {
                    matches_filter_pattern(pattern, name)
                        || matches_filter_pattern(pattern, &format!("{package}::{name}"))
                }) {
                    matches_filter = true;
                    out.matched_filters.insert(pattern.clone());
                }
            }
            let wanted = matches_function && matches_filter;
            if !wanted {
                out.filtered += 1;
            }
            wanted
        };
        let entry = |name: String, is_main: bool, func: FuncId, instance: Option<FunctionId>| {
            PlannedEntry {
                name,
                is_main,
                func,
                instance,
            }
        };
        let main = self.context.get_main_function(&self.crate_id);
        if let Some(main) = main
            && wanted(&mut out, &["main"])
        {
            out.entries
                .push(entry("main".to_string(), true, main, None));
        }
        if mode == EntryMode::Main || (mode == EntryMode::Auto && self.package.is_binary()) {
            return out;
        }

        let functions = crate_functions(&self.context, self.crate_id);
        for func in &functions.concrete {
            if Some(*func) != main {
                let name = function_path(&self.context, func);
                if wanted(&mut out, &[&name]) {
                    out.entries.push(entry(name, false, *func, None));
                }
            }
        }

        // Generic functions cannot be lowered on their own. Their concrete
        // instantiations exist in the SSA of every function that calls them
        // (tests included), so each one is analyzed as its own entry point.
        if !functions.generic.is_empty() {
            let selective = function_filter.is_some() || !filters.is_empty();
            let sources: Vec<FuncId> = functions
                .concrete
                .iter()
                .chain(&functions.tests)
                .copied()
                .chain(main)
                .collect();
            // Whether each function name seen so far is wanted.
            let mut seen: BTreeMap<String, bool> = BTreeMap::new();
            for source in sources {
                for (instance, name) in generic_instances(&self.context, source, &functions.generic)
                {
                    // The SSA only keeps a function's own name. One instance
                    // stands for all functions of that name, except when one of
                    // them was asked for: it could be any of these.
                    let paths = &functions.generic[&name];
                    match seen.get(&name) {
                        Some(true) if selective && paths.len() > 1 => {}
                        Some(_) => continue,
                        None => {
                            let names: Vec<&str> = std::iter::once(&name)
                                .chain(paths)
                                .map(String::as_str)
                                .collect();
                            let wanted = wanted(&mut out, &names);
                            seen.insert(name.clone(), wanted);
                            if !wanted {
                                continue;
                            }
                        }
                    }
                    let label = format!(
                        "{name} (instantiated from {})",
                        self.context.function_name(&source)
                    );
                    out.entries
                        .push(entry(label, false, source, Some(instance)));
                }
            }
        }
        out
    }

    fn lower_entry(&mut self, entry: &PlannedEntry) -> EntrySsa {
        let ssa = optimized_ssa(&self.context, entry.func, entry.instance, &self.ssa_options);
        EntrySsa {
            name: entry.name.clone(),
            is_main: entry.is_main,
            ssa,
        }
    }

    fn sources(&self) -> Vec<SourceFile> {
        let file_manager = &self.loaded.file_manager;
        let mut sources: Vec<SourceFile> = self
            .context
            .crate_files(&self.crate_id)
            .iter()
            .filter_map(|file_id| {
                let path = file_manager.path(*file_id)?;
                Some(SourceFile {
                    name: file_manager
                        .as_file_map()
                        .get_name(*file_id)
                        .ok()?
                        .to_string(),
                    display: display_name(&self.loaded.workspace.root_dir, path),
                    text: file_manager.fetch_file(*file_id)?.to_string(),
                })
            })
            .collect();
        sources.sort_by(|a, b| a.display.cmp(&b.display));
        sources
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WorkerLine {
    index: usize,
    ssa: Option<String>,
    error: Option<String>,
}

/// First line a worker prints, so the parent can check both planned alike.
#[derive(serde::Serialize, serde::Deserialize)]
struct WorkerPlan {
    plan: Vec<String>,
}

/// Entry point of the hidden `__lower` subcommand: plan `package` exactly as
/// the parent did, print the plan, then lower each entry index read from stdin
/// and answer with one JSON line, until stdin closes.
pub fn worker_main(
    program_dir: &Path,
    package: &str,
    entry: EntryMode,
    function_filter: Option<&str>,
    filters: &[String],
) -> Result<(), String> {
    on_compiler_thread(|| {
        let loaded = load_workspace(program_dir, Some(package), false)?;
        let package = loaded
            .workspace
            .into_iter()
            .next()
            .ok_or("package not found")?;
        let mut prepared = PreparedPackage::new(&loaded, package)?;
        let plan = prepared.plan(entry, function_filter, filters).entries;
        let mut stdout = std::io::stdout().lock();
        let mut send = |line: String| {
            writeln!(stdout, "{line}")
                .and_then(|_| stdout.flush())
                .map_err(|e| e.to_string())
        };
        let header = WorkerPlan {
            plan: plan.iter().map(|e| e.name.clone()).collect(),
        };
        send(serde_json::to_string(&header).map_err(|e| e.to_string())?)?;
        for line in std::io::stdin().lock().lines() {
            let line = line.map_err(|e| e.to_string())?;
            let Some(planned) = line
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|i| plan.get(i).map(|p| (i, p)))
            else {
                continue;
            };
            let (index, planned) = planned;
            let (ssa, error) = match prepared.lower_entry(planned).ssa {
                Ok(ssa) => (Some(ssa), None),
                Err(e) => (None, Some(e)),
            };
            send(
                serde_json::to_string(&WorkerLine { index, ssa, error })
                    .map_err(|e| e.to_string())?,
            )?;
        }
        Ok(())
    })
}

/// A running worker process that lowers the entries it is sent.
struct Session {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: mpsc::Receiver<String>,
    lowered: usize,
    /// Resident memory once the crate is loaded and planned.
    baseline: Option<u64>,
}

/// The compiler keeps memory from every entry a worker lowers, so a worker is
/// replaced once it has grown this much since it loaded the crate (Linux,
/// where its size can be read) ...
const WORKER_RECYCLE_GROWTH: u64 = 2 * 1024 * 1024 * 1024;
/// ... or after this many entries everywhere.
const WORKER_RECYCLE_ENTRIES: usize = 256;

enum Outcome {
    Done(Result<String, String>),
    /// The worker died; the message says how.
    Failed(String),
    /// The entry used up its time budget.
    TimedOut,
    /// The worker outgrew its memory share and was stopped.
    OverMemory,
}

/// A `/proc/meminfo` field in bytes, where the platform exposes it.
fn meminfo_bytes(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with(field))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

const GIB: u64 = 1024 * 1024 * 1024;

/// Resident memory of a process, where the platform exposes it.
fn resident_bytes(pid: u32) -> Option<u64> {
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

impl Session {
    fn start(pool: &Pool) -> Result<Session, String> {
        let Pool {
            worker,
            options,
            package,
            plan,
            startup,
        } = *pool;
        // `--name=value`, so that a value starting with a dash is not an option.
        let option = |name: &str, value: &OsStr| {
            let mut arg = OsString::from(format!("--{name}="));
            arg.push(value);
            arg
        };
        let mut command = Command::new(&worker.exe);
        command
            .arg("__lower")
            .arg(option("program-dir", options.program_dir.as_os_str()))
            .arg(option("package", package.name.to_string().as_ref()))
            .arg(option("entry", options.entry.as_arg().as_ref()));
        if let Some(filter) = options.function_filter {
            command.arg(option("function", filter.as_ref()));
        }
        for pattern in options.filter {
            command.arg(option("filter", pattern.as_ref()));
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start worker {}: {e}", worker.exe.display()))?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut session = Session {
            child,
            stdin,
            lines,
            lowered: 0,
            baseline: None,
        };
        let header = session
            .lines
            .recv_timeout(startup.max(worker.timeout))
            .ok()
            .and_then(|line| serde_json::from_str::<WorkerPlan>(&line).ok());
        let expected: Vec<&str> = plan.iter().map(|e| e.name.as_str()).collect();
        match header {
            Some(header) if header.plan == expected => {
                session.baseline = resident_bytes(session.child.id());
                Ok(session)
            }
            Some(_) => {
                session.kill();
                Err(
                    "the worker planned different entry points (was noirspect rebuilt mid-run?)"
                        .to_string(),
                )
            }
            None => {
                session.kill();
                Err("the worker did not start".to_string())
            }
        }
    }

    /// Lower one entry. The worker is gone after anything but `Done`.
    fn lower(&mut self, index: usize, timeout: Duration, memory_cap: Option<u64>) -> Outcome {
        if writeln!(self.stdin, "{index}")
            .and_then(|_| self.stdin.flush())
            .is_err()
        {
            return Outcome::Failed("the compiler crashed on this entry".to_string());
        }
        let started = std::time::Instant::now();
        loop {
            match self.lines.recv_timeout(Duration::from_secs(1)) {
                Ok(line) => {
                    let Ok(parsed) = serde_json::from_str::<WorkerLine>(&line) else {
                        continue;
                    };
                    if parsed.index == index {
                        return Outcome::Done(match (parsed.ssa, parsed.error) {
                            (Some(ssa), _) => Ok(ssa),
                            (None, error) => Err(error.unwrap_or_default()),
                        });
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if started.elapsed() >= timeout {
                        return Outcome::TimedOut;
                    }
                    if let (Some(cap), Some(used)) = (memory_cap, resident_bytes(self.child.id()))
                        && used > cap
                    {
                        return Outcome::OverMemory;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Outcome::Failed("the compiler crashed on this entry".to_string());
                }
            }
        }
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Whether the worker has grown enough that a fresh one would be cheaper.
    fn worn_out(&self) -> bool {
        let grown = match (self.baseline, resident_bytes(self.child.id())) {
            (Some(base), Some(now)) => now.saturating_sub(base) > WORKER_RECYCLE_GROWTH,
            _ => false,
        };
        self.lowered >= WORKER_RECYCLE_ENTRIES || grown
    }

    fn finish(mut self) {
        drop(self.stdin);
        let _ = self.child.wait();
    }
}

/// Lower `plan` in up to `worker.jobs` long-lived worker processes, handing
/// out one entry at a time so slow entries do not hold up the others. An
/// entry over budget kills its worker and is skipped.
///
/// Some circuits need many gigabytes to compile, and several of them at once
/// can exhaust the machine. Each worker therefore gets a share of memory; an
/// entry that outgrows it is put aside and retried at the end, alone, with
/// most of the memory then available. `--entry-timeout` is the total time an
/// entry may take, so the retry only gets what the first attempt left.
///
/// A worker that does not start is an error: it says nothing about the entry,
/// and leaving the entries out would look like a clean result.
fn lower_in_workers(
    worker: &Worker,
    options: &LoadOptions,
    package: &Package,
    plan: &[PlannedEntry],
    startup: Duration,
) -> Result<Vec<EntrySsa>, String> {
    let jobs = worker.jobs.clamp(1, plan.len().max(1));
    let share = meminfo_bytes("MemTotal:").map(|total| (total / 2 / jobs as u64).max(2 * GIB));
    let all: Vec<(usize, Duration)> = (0..plan.len()).map(|i| (i, worker.timeout)).collect();
    let pool = Pool {
        worker,
        options,
        package,
        plan,
        startup,
    };
    let (mut results, deferred) = lower_pass(&pool, &all, jobs, share.filter(|_| jobs > 1))?;
    if !deferred.is_empty() {
        let alone = meminfo_bytes("MemAvailable:").map(|available| available / 4 * 3);
        let (retried, still_too_big) = lower_pass(&pool, &deferred, 1, alone)?;
        for (index, lowered) in retried.into_iter().enumerate() {
            if lowered.is_some() {
                results[index] = lowered;
            }
        }
        for (index, _) in still_too_big {
            let gib = alone.unwrap_or_default() as f64 / GIB as f64;
            results[index] = Some(Err(format!(
                "lowering needed more than {gib:.1} GiB of memory; skipped"
            )));
        }
    }
    Ok(plan
        .iter()
        .zip(results)
        .map(|(entry, ssa)| EntrySsa {
            name: entry.name.clone(),
            is_main: entry.is_main,
            ssa: ssa.unwrap_or_else(|| Err("not lowered".to_string())),
        })
        .collect())
}

type Budgeted = (usize, Duration);

/// Results indexed like the plan, and the entries that need another attempt.
type Pass = (Vec<Option<Result<String, String>>>, Vec<Budgeted>);

/// What every worker of one package is started with.
#[derive(Clone, Copy)]
struct Pool<'a> {
    worker: &'a Worker,
    options: &'a LoadOptions<'a>,
    package: &'a Package,
    plan: &'a [PlannedEntry],
    /// How long a worker may take to check and plan the package.
    startup: Duration,
}

/// Lower `entries` (plan index, time left) with `jobs` workers; returns the
/// results (indexed like `plan`) and the entries that outgrew `memory_cap`,
/// with the time they have left. Fails when a worker does not start.
fn lower_pass(
    pool: &Pool,
    entries: &[Budgeted],
    jobs: usize,
    memory_cap: Option<u64>,
) -> Result<Pass, String> {
    let (worker, plan) = (pool.worker, pool.plan);
    let timed_out = || {
        format!(
            "lowering took longer than {}s; skipped",
            worker.timeout.as_secs()
        )
    };
    let queue = std::sync::Mutex::new(entries.iter().rev().copied().collect::<Vec<_>>());
    let results = std::sync::Mutex::new(vec![None::<Result<String, String>>; plan.len()]);
    let deferred = std::sync::Mutex::new(Vec::new());
    let fatal = std::sync::Mutex::new(None::<String>);
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                let mut session: Option<Session> = None;
                while let Some((index, budget)) = queue.lock().expect("queue lock").pop() {
                    if fatal.lock().expect("fatal lock").is_some() {
                        break;
                    }
                    if session.is_none() {
                        match Session::start(pool) {
                            Ok(started) => session = Some(started),
                            Err(error) => {
                                *fatal.lock().expect("fatal lock") = Some(error);
                                break;
                            }
                        }
                    }
                    let running = session.as_mut().expect("running session");
                    let started = std::time::Instant::now();
                    let outcome = running.lower(index, budget, memory_cap);
                    if std::env::var_os("NOIRSPECT_TRACE").is_some() {
                        let state = match &outcome {
                            Outcome::Done(Ok(_)) => "ok".to_string(),
                            Outcome::Done(Err(e)) | Outcome::Failed(e) => {
                                e.lines().next().unwrap_or_default().to_string()
                            }
                            Outcome::OverMemory => "over memory share".to_string(),
                            Outcome::TimedOut => timed_out(),
                        };
                        let rss =
                            resident_bytes(running.child.id()).unwrap_or_default() / (1024 * 1024);
                        eprintln!(
                            "noirspect: [{index}] {} {:.1}s {rss} MiB: {state}",
                            plan[index].name,
                            started.elapsed().as_secs_f64()
                        );
                    }
                    match outcome {
                        Outcome::Done(lowered) => {
                            running.lowered += 1;
                            if running.worn_out() {
                                session.take().expect("running session").finish();
                            }
                            results.lock().expect("results lock")[index] = Some(lowered);
                        }
                        Outcome::Failed(error) => {
                            session.take().expect("running session").kill();
                            results.lock().expect("results lock")[index] = Some(Err(error));
                        }
                        Outcome::TimedOut => {
                            session.take().expect("running session").kill();
                            results.lock().expect("results lock")[index] = Some(Err(timed_out()));
                        }
                        Outcome::OverMemory => {
                            session.take().expect("running session").kill();
                            match budget.checked_sub(started.elapsed()) {
                                Some(left) if left >= Duration::from_secs(1) => {
                                    deferred.lock().expect("deferred lock").push((index, left));
                                }
                                _ => {
                                    results.lock().expect("results lock")[index] =
                                        Some(Err(timed_out()))
                                }
                            }
                        }
                    }
                }
                if let Some(running) = session {
                    running.finish();
                }
            });
        }
    });
    if let Some(error) = fatal.into_inner().expect("fatal lock") {
        return Err(error);
    }
    let mut deferred = deferred.into_inner().expect("deferred lock");
    deferred.sort_unstable_by_key(|(index, _)| *index);
    Ok((results.into_inner().expect("results lock"), deferred))
}

fn display_name(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// The crate's functions, sorted by how the analysis can reach them.
struct CrateFunctions {
    /// Constrained, non-generic functions with bodies: lowered on their own.
    concrete: Vec<FuncId>,
    /// Constrained functions that cannot be lowered as `main` (generic, or taking
    /// references or vectors): only reachable through their instances in callers.
    /// The paths of all functions with a name, by that name.
    generic: BTreeMap<String, Vec<String>>,
    /// Test functions, which instantiate generic code with concrete types.
    tests: Vec<FuncId>,
}

fn crate_functions(context: &Context, crate_id: CrateId) -> CrateFunctions {
    let module = crate_to_module(crate_id, &context.def_maps, &context.def_interner, false);
    let mut all = Vec::new();
    collect_functions(&module, &mut all);
    all.sort();
    all.dedup();
    let mut out = CrateFunctions {
        concrete: Vec::new(),
        generic: BTreeMap::new(),
        tests: Vec::new(),
    };
    for func in all {
        let interner = &context.def_interner;
        let meta = interner.function_meta(&func);
        let kind = interner
            .function_attributes(&func)
            .function()
            .map(|f| &f.kind);
        let has_body = interner.function(&func).try_as_expr().is_some();
        if matches!(kind, Some(FunctionAttributeKind::Test(_))) {
            out.tests.push(func);
            continue;
        }
        let special = matches!(
            kind,
            Some(
                FunctionAttributeKind::Foreign(_)
                    | FunctionAttributeKind::Builtin(_)
                    | FunctionAttributeKind::Oracle(_)
                    | FunctionAttributeKind::FuzzingHarness(_)
            )
        );
        if special
            || !has_body
            || meta.is_unconstrained()
            || interner.function_modifiers(&func).is_comptime
        {
            continue;
        }
        // A function-typed parameter becomes an opaque value at an entry point, so
        // any constraint made through it (an order check passed in as a closure)
        // would be invisible and the analysis would report it missing.
        let takes_function = meta
            .parameters
            .0
            .iter()
            .any(|(_, typ, _)| matches!(typ.follow_bindings(), Type::Function(..)));
        if takes_function {
            continue;
        }
        let generic = !meta.all_generics.is_empty() || !meta.trait_constraints.is_empty();
        let main_compatible = meta
            .parameters
            .0
            .iter()
            .all(|(_, typ, _)| can_be_main_parameter(typ));
        if !generic && main_compatible {
            out.concrete.push(func);
        } else {
            out.generic
                .entry(interner.function_name(&func).to_string())
                .or_default()
                .push(function_path(context, &func));
        }
    }
    out
}

/// The path of `func` in the crate that defines it: a default method that a type
/// inherits from a trait lives in the crate of the trait.
fn function_path(context: &Context, func: &FuncId) -> String {
    let crate_id = context.def_interner.function_module(*func).krate;
    context.fully_qualified_function_name(&crate_id, func)
}

/// `main` cannot take references or vectors; such functions are analyzed
/// through their instances in callers instead.
fn can_be_main_parameter(typ: &Type) -> bool {
    match typ.follow_bindings() {
        Type::Reference(..) | Type::Vector(..) => false,
        Type::Array(_, element) => can_be_main_parameter(&element),
        Type::Tuple(elements) => elements.iter().all(can_be_main_parameter),
        _ => true,
    }
}

fn collect_functions(module: &items::Module, out: &mut Vec<FuncId>) {
    for (_, item) in &module.items {
        collect_item(item, out);
    }
}

fn collect_item(item: &items::Item, out: &mut Vec<FuncId>) {
    match item {
        items::Item::Module(m) => collect_functions(m, out),
        items::Item::Function(f) => out.push(*f),
        items::Item::DataType(t) => {
            t.impls
                .iter()
                .for_each(|i| out.extend(i.methods.iter().map(|(_, f)| *f)));
            t.trait_impls
                .iter()
                .for_each(|i| out.extend(i.methods.iter().copied()));
        }
        items::Item::PrimitiveType(t) => {
            t.impls
                .iter()
                .for_each(|i| out.extend(i.methods.iter().map(|(_, f)| *f)));
            t.trait_impls
                .iter()
                .for_each(|i| out.extend(i.methods.iter().copied()));
        }
        items::Item::Impl(i) => out.extend(i.methods.iter().map(|(_, f)| *f)),
        items::Item::TraitImpl(i) => out.extend(i.methods.iter().copied()),
        _ => {}
    }
}

/// Constrained instantiations of the crate's generic functions in `source`'s SSA.
fn generic_instances(
    context: &Context,
    source: FuncId,
    generic: &BTreeMap<String, Vec<String>>,
) -> Vec<(FunctionId, String)> {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let program = monomorphize(source, &context.def_interner, false).ok()?;
        let ssa = generate_ssa(program).ok()?;
        Some(
            ssa.functions
                .iter()
                .filter(|(id, f)| {
                    **id != ssa.main_id
                        && generic.contains_key(f.name())
                        && f.to_string().starts_with("acir")
                })
                .map(|(id, f)| (*id, f.name().to_string()))
                .collect::<Vec<_>>(),
        )
    }));
    outcome.ok().flatten().unwrap_or_default()
}

/// Lower `func` to optimized SSA. With `instance`, the SSA function of that id
/// inside `func`'s program becomes the entry point instead of `func` itself, so
/// a generic function is analyzed with its own parameters as circuit inputs.
fn optimized_ssa(
    context: &Context,
    func: FuncId,
    instance: Option<FunctionId>,
    ssa_options: &SsaEvaluatorOptions,
) -> Result<String, String> {
    let file_manager = context.file_manager.clone();
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        let program = monomorphize(func, &context.def_interner, false)
            .map_err(|e| CustomDiagnostic::from(e).message)?;
        let mut ssa = generate_ssa(program).map_err(|e| CustomDiagnostic::from(e).message)?;
        if let Some(instance) = instance {
            ssa.main_id = instance;
        }
        let builder =
            SsaBuilder::from_ssa(ssa, SsaLogging::None, false, false, Some(&file_manager));
        // With a generic instance standing in for `main`, `&mut` parameters stay
        // memory, which this pass asserts is gone. It only marks array writes
        // that may happen in place, which the rules do not look at.
        let passes: Vec<_> = primary_passes(ssa_options)
            .into_iter()
            .filter(|pass| instance.is_none() || pass.msg() != "Mutable Array Set Optimizations")
            .collect();
        let builder = builder
            .run_passes(&passes)
            .map_err(|e| CustomDiagnostic::from(e).message)?;
        Ok(builder.ssa().print_with(Some(&file_manager)).to_string())
    }));
    match outcome {
        Ok(result) => result,
        Err(panic) => {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown panic".to_string());
            Err(format!("compiler panicked: {message}"))
        }
    }
}

fn render_diagnostics(diagnostics: &[&CustomDiagnostic], file_manager: &FileManager) -> String {
    diagnostics
        .iter()
        .map(|d| {
            let file = file_manager
                .path(d.file)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            format!("  {file}: {}", d.message)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::matches_filter_pattern;

    #[test]
    fn filter_patterns_support_substring_and_glob() {
        assert!(matches_filter_pattern("my_mod::verify", "my_mod::verify"));
        assert!(matches_filter_pattern(
            "my_mod::verify",
            "pkg::my_mod::verify_sig"
        ));
        assert!(!matches_filter_pattern("my_mod::verify", "other::check"));

        assert!(matches_filter_pattern("*::verify_*", "my_mod::verify_sig"));
        assert!(!matches_filter_pattern("*::verify_*", "my_mod::check_sig"));
        assert!(matches_filter_pattern("vuln_?", "vuln_1"));
        assert!(!matches_filter_pattern("vuln_?", "vuln_10"));
    }
}
