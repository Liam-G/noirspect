//! noirspect: find under-constrained values in Noir circuits.

pub mod changes;
pub mod driver;
pub mod graph;
pub mod report;
pub mod rules;
pub mod source;
pub mod ssa;

use changes::Changes;
use driver::{EntryMode, LoadOptions, Worker, WorkspaceSsa};
use rules::{Finding, RULES, Severity};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    pub program_dir: PathBuf,
    pub package: Option<String>,
    pub workspace: bool,
    pub entry: EntryMode,
    pub function: Option<String>,
    /// Substring or glob filters on entry point or function path.
    pub filter: Vec<String>,
    /// Report only findings that involve these `.nr` source files (empty = all files).
    pub only_files: Vec<PathBuf>,
    /// Analyze only the packages these changes can affect.
    pub changes: Option<Changes>,
    pub min_severity: Severity,
    /// Rules to run; rules not listed are skipped.
    pub rules: BTreeSet<&'static str>,
    /// Lower entries in worker processes with a time budget; `None` lowers in-process.
    pub worker: Option<Worker>,
    /// Fingerprints of accepted findings (from an earlier JSON report) to leave out.
    pub baseline: BTreeSet<String>,
}

impl AnalysisOptions {
    pub fn new(program_dir: impl Into<PathBuf>) -> Self {
        AnalysisOptions {
            program_dir: program_dir.into(),
            package: None,
            workspace: false,
            entry: EntryMode::Auto,
            function: None,
            filter: Vec::new(),
            only_files: Vec::new(),
            changes: None,
            min_severity: Severity::Info,
            rules: RULES
                .iter()
                .filter(|r| r.default_enabled)
                .map(|r| r.id)
                .collect(),
            worker: None,
            baseline: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct EntryError {
    pub package: String,
    pub entry: String,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct Analysis {
    pub root: PathBuf,
    pub packages: Vec<String>,
    pub entries_analyzed: usize,
    /// Entry points excluded by `--function` or `--filter`.
    pub entries_filtered: usize,
    /// Packages that `--only-file` and `--changed-since` leave out.
    pub packages_skipped: Vec<String>,
    pub findings: Vec<Finding>,
    /// Entry points the compiler could not lower to SSA; they are skipped.
    pub skipped: Vec<EntryError>,
    /// Findings left out because the baseline already accepted them.
    pub baselined: usize,
    /// Things the user should know that are neither findings nor errors.
    pub warnings: Vec<String>,
}

pub fn analyze(options: &AnalysisOptions) -> Result<Analysis, String> {
    let workspace = driver::load(&LoadOptions {
        program_dir: &options.program_dir,
        package: options.package.as_deref(),
        workspace: options.workspace,
        entry: options.entry,
        function_filter: options.function.as_deref(),
        filter: &options.filter,
        only_files: &options.only_files,
        changes: options.changes.as_ref(),
        worker: options.worker.clone(),
    })?;
    Ok(analyze_loaded(&workspace, options))
}

pub fn analyze_loaded(workspace: &WorkspaceSsa, options: &AnalysisOptions) -> Analysis {
    let mut findings = Vec::new();
    let mut skipped = Vec::new();
    let mut entries_analyzed = 0;
    let mut entries_filtered = 0;
    // Findings carry report paths; the compiler's printed names map onto them.
    let display: HashMap<&str, &str> = workspace
        .packages
        .iter()
        .flat_map(|p| {
            p.sources
                .iter()
                .map(|s| (s.name.as_str(), s.display.as_str()))
        })
        .collect();
    let sources: HashMap<&str, &str> = workspace
        .packages
        .iter()
        .flat_map(|p| {
            p.sources
                .iter()
                .map(|s| (s.display.as_str(), s.text.as_str()))
        })
        .collect();

    for package in &workspace.packages {
        entries_filtered += package.entries_filtered;
        let own_files: HashSet<&str> = package.sources.iter().map(|s| s.display.as_str()).collect();
        for entry in &package.entries {
            let text = match &entry.ssa {
                Ok(text) => text,
                Err(error) => {
                    skipped.push(EntryError {
                        package: package.name.clone(),
                        entry: entry.name.clone(),
                        error: error.clone(),
                    });
                    continue;
                }
            };
            entries_analyzed += 1;
            let program = ssa::parse_program(text);
            for func in program.acir_functions() {
                let g = graph::Graph::build(&program, func);
                for mut finding in rules::check_function(&g) {
                    // Library entry points: a value that escapes through the return
                    // value may be checked by the caller.
                    if finding.escapes && !entry.is_main {
                        continue;
                    }
                    finding.entry = entry.name.clone();
                    finding.package = package.name.clone();
                    let normalize = |file: &mut String| {
                        *file = match display.get(file.as_str()) {
                            Some(shown) => shown.to_string(),
                            None => normalize_file(&workspace.root, file),
                        }
                    };
                    if let Some(loc) = &mut finding.loc {
                        normalize(&mut loc.file);
                    }
                    for related in &mut finding.related {
                        normalize(&mut related.loc.file);
                    }
                    // Only report code that belongs to the analyzed packages.
                    if finding
                        .loc
                        .as_ref()
                        .is_some_and(|l| own_files.contains(l.file.as_str()))
                    {
                        findings.push(finding);
                    }
                }
            }
        }
        for file in &package.sources {
            for mut finding in source::empty_safety_comments(&file.display, &file.text) {
                finding.package = package.name.clone();
                findings.push(finding);
            }
        }
    }

    findings.retain(|f| {
        options.rules.contains(f.rule)
            && f.rule().severity >= options.min_severity
            && !f
                .loc
                .as_ref()
                .and_then(|l| sources.get(l.file.as_str()))
                .is_some_and(|text| source::is_suppressed(f, text))
    });
    let mut findings = dedupe(findings);
    assign_fingerprints(&mut findings, &sources);
    // Fingerprints count identical lines, so files are left out only now.
    let only_files: HashMap<&str, &BTreeSet<String>> = workspace
        .packages
        .iter()
        .filter_map(|p| Some((p.name.as_str(), p.only_files.as_ref()?)))
        .collect();
    findings.retain(|f| {
        only_files.get(f.package.as_str()).is_none_or(|files| {
            f.loc
                .iter()
                .chain(f.related.iter().map(|r| &r.loc))
                .any(|loc| files.contains(&loc.file))
        })
    });
    let narrowed = options.function.is_some() || !options.filter.is_empty();
    let before = findings.len();
    findings.retain(|f| {
        !options.baseline.contains(&f.fingerprint) || (narrowed && !identified_alone(f, &sources))
    });
    let baselined = before - findings.len();

    Analysis {
        root: workspace.root.clone(),
        packages: workspace.packages.iter().map(|p| p.name.clone()).collect(),
        packages_skipped: workspace
            .packages
            .iter()
            .filter(|p| p.skipped)
            .map(|p| p.name.clone())
            .collect(),
        entries_analyzed,
        entries_filtered,
        findings,
        skipped,
        baselined,
        warnings: workspace.warnings.clone(),
    }
}

/// The text of a finding's line, however it is indented.
fn line_text(finding: &Finding, sources: &HashMap<&str, &str>) -> String {
    finding
        .loc
        .as_ref()
        .and_then(|loc| {
            let line = loc.line.saturating_sub(1) as usize;
            sources.get(loc.file.as_str())?.lines().nth(line)
        })
        .map(normalize_line)
        .unwrap_or_default()
}

fn normalize_line(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether a finding's fingerprint is the same in a run that leaves out entry
/// points. The fingerprint counts the findings on identical lines, so when
/// there is another such line, a finding from a left-out entry point may be
/// missing from the count, and the fingerprint may be another finding's.
fn identified_alone(finding: &Finding, sources: &HashMap<&str, &str>) -> bool {
    // Comments are read from every source file, whatever the entry points.
    if finding.rule == "NUC-008" {
        return true;
    }
    let text = line_text(finding, sources);
    let file = finding
        .loc
        .as_ref()
        .and_then(|l| sources.get(l.file.as_str()));
    file.is_some_and(|f| f.lines().filter(|l| normalize_line(l) == text).count() == 1)
}

/// Fingerprint each finding by rule, file and the text of its line (plus an
/// occurrence count for identical lines), so edits elsewhere in the file keep
/// it stable while a change to the flagged line itself makes it new again.
fn assign_fingerprints(findings: &mut [Finding], sources: &HashMap<&str, &str>) {
    let mut seen: HashMap<(String, String, String), usize> = HashMap::new();
    for f in findings.iter_mut() {
        let (file, text) = match &f.loc {
            Some(loc) => (loc.file.clone(), line_text(f, sources)),
            None => (String::new(), f.message.clone()),
        };
        let key = (f.rule.to_string(), file, text);
        let occurrence = seen.entry(key.clone()).or_default();
        *occurrence += 1;
        f.fingerprint = format!(
            "{:016x}",
            fnv1a(&format!("{}\0{}\0{}\0{occurrence}", key.0, key.1, key.2))
        );
    }
}

fn fnv1a(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Printed SSA locations are relative to the workspace root or absolute.
fn normalize_file(root: &Path, file: &str) -> String {
    let path = Path::new(file);
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

/// The same hint is seen from every entry point that inlines it; keep one finding.
fn dedupe(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(|a, b| {
        let key = |f: &Finding| {
            (
                std::cmp::Reverse(f.rule().severity),
                f.rule,
                f.loc.clone(),
                f.related.clone(),
            )
        };
        key(a).cmp(&key(b))
    });
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert((f.rule, f.loc.clone(), f.related.clone())));
    findings
}
