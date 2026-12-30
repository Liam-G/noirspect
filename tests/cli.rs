//! End-to-end tests of the `noirspect` binary: exit codes, report formats,
//! policy options and suppression comments.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name)
}

fn noirspect(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_noirspect"))
        .args(args)
        .output()
        .expect("run noirspect")
}

fn lint(dir: &Path, extra: &[&str]) -> Output {
    let dir = dir.to_str().unwrap();
    let mut args = vec!["lint", "--program-dir", dir];
    args.extend_from_slice(extra);
    noirspect(&args)
}

fn rule_ids(report: &Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn findings_exit_2_and_clean_exits_0() {
    let vulnerable = lint(&example("vulnerable"), &[]);
    assert_eq!(
        vulnerable.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&vulnerable.stderr)
    );
    let text = String::from_utf8(vulnerable.stdout).unwrap();
    for rule in ["NUC-002", "NUC-003", "NUC-004", "NUC-008"] {
        assert!(text.contains(rule), "missing {rule} in:\n{text}");
    }

    let fixed = lint(&example("fixed"), &[]);
    assert_eq!(
        fixed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&fixed.stdout)
    );
}

#[test]
fn usage_errors_exit_1() {
    let missing = lint(Path::new("/nonexistent/noirspect"), &[]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("noirspect: error:"));

    let unknown_rule = lint(&example("fixed"), &["--disable", "NUC-999"]);
    assert_eq!(unknown_rule.status.code(), Some(1));
}

#[test]
fn json_report_has_locations_and_summary() {
    let out = lint(
        &example("vulnerable"),
        &["--format", "json", "--entry-timeout", "0"],
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("json report");
    assert_eq!(report["schema_version"], "1.0");
    assert_eq!(report["summary"]["findings"], 4);
    assert_eq!(report["summary"]["high"], 3);
    let remainder = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "NUC-002")
        .unwrap();
    assert_eq!(remainder["file"], "src/main.nr");
    assert_eq!(remainder["line"], 11);
    assert_eq!(remainder["related"][0]["line"], 12);
}

#[test]
fn sarif_report_is_code_scanning_shaped() {
    let out = lint(&example("vulnerable"), &["--format", "sarif"]);
    let sarif: Value = serde_json::from_slice(&out.stdout).expect("sarif report");
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "noirspect");
    assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 9);
    assert!(run["results"][0]["partialFingerprints"]["noirspect/v1"].is_string());
    let result = &run["results"][0];
    assert_eq!(result["level"], "error");
    let location = &result["locations"][0]["physicalLocation"];
    // Relative to the working directory (the crate root under `cargo test`).
    assert_eq!(
        location["artifactLocation"]["uri"],
        "examples/vulnerable/src/main.nr"
    );
    assert!(location["region"]["startLine"].as_u64().unwrap() > 0);
    assert!(result["relatedLocations"][0]["message"]["text"].is_string());
}

#[test]
fn policy_options_filter_findings() {
    let high_only = lint(
        &example("vulnerable"),
        &["--format", "json", "--min-severity", "high"],
    );
    let report: Value = serde_json::from_slice(&high_only.stdout).unwrap();
    assert_eq!(rule_ids(&report), ["NUC-002", "NUC-003", "NUC-004"]);

    let disabled = lint(
        &example("vulnerable"),
        &[
            "--format",
            "json",
            "--disable",
            "NUC-003",
            "--disable",
            "nuc-008",
        ],
    );
    let report: Value = serde_json::from_slice(&disabled.stdout).unwrap();
    assert_eq!(rule_ids(&report), ["NUC-002", "NUC-004"]);

    let dir = tempdir("config");
    let config = dir.join("noirspect.toml");
    std::fs::write(
        &config,
        "[noirspect]\nformat = \"json\"\ndisable = [\"NUC-002\", \"NUC-004\", \"NUC-008\"]\n",
    )
    .unwrap();
    let configured = lint(
        &example("vulnerable"),
        &["--config", config.to_str().unwrap()],
    );
    let report: Value = serde_json::from_slice(&configured.stdout).unwrap();
    assert_eq!(rule_ids(&report), ["NUC-003"]);
}

#[test]
fn output_file_is_written() {
    let dir = tempdir("output");
    let path = dir.join("report.sarif");
    let out = lint(
        &example("vulnerable"),
        &["--format", "sarif", "--output", path.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let sarif: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
}

#[test]
fn ignore_comments_suppress_findings() {
    let dir = tempdir("suppress");
    copy_dir(&example("vulnerable"), &dir);
    let main = dir.join("src/main.nr");
    let source = std::fs::read_to_string(&main).unwrap().replace(
        "    let (q, r) = unsafe { div_hint(n, d) };",
        "    // noirspect-ignore: NUC-002\n    let (q, r) = unsafe { div_hint(n, d) };",
    );
    std::fs::write(&main, source).unwrap();
    let out = lint(&dir, &["--format", "json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!rule_ids(&report).contains(&"NUC-002".to_string()));
    assert!(rule_ids(&report).contains(&"NUC-004".to_string()));
}

#[test]
fn baseline_leaves_out_accepted_findings() {
    let dir = tempdir("baseline");
    copy_dir(&example("vulnerable"), &dir);
    let baseline = dir.join("baseline.json");
    let first = lint(
        &dir,
        &["--format", "json", "--output", baseline.to_str().unwrap()],
    );
    assert_eq!(first.status.code(), Some(2));

    // Unrelated edits above the findings move every line but keep the fingerprints.
    let main = dir.join("src/main.nr");
    let source = std::fs::read_to_string(&main).unwrap();
    std::fs::write(
        &main,
        format!("// a new header line\n// and another\n{source}"),
    )
    .unwrap();
    let accepted = lint(
        &dir,
        &["--format", "json", "--baseline", baseline.to_str().unwrap()],
    );
    assert_eq!(
        accepted.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&accepted.stdout)
    );
    let report: Value = serde_json::from_slice(&accepted.stdout).unwrap();
    assert_eq!(report["summary"]["baselined"], 4);

    // A new bug is still reported.
    let source = std::fs::read_to_string(&main).unwrap().replace(
        "fn main(",
        "unconstrained fn inv_hint(x: Field) -> Field { 1 / x }\n\nfn check_inv(x: Field) {\n    // Safety: checked\n    let inv = unsafe { inv_hint(x) };\n    assert(inv != 0);\n}\n\nfn main(",
    );
    let source = source.replace(
        "    (div(n, d), is_zero(x), to_bits(byte))",
        "    check_inv(x);\n    (div(n, d), is_zero(x), to_bits(byte))",
    );
    std::fs::write(&main, source).unwrap();
    let regressed = lint(
        &dir,
        &["--format", "json", "--baseline", baseline.to_str().unwrap()],
    );
    assert_eq!(regressed.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&regressed.stdout).unwrap();
    assert_eq!(rule_ids(&report), ["NUC-001"]);

    let not_a_report = dir.join("Nargo.toml");
    let bad = lint(&dir, &["--baseline", not_a_report.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn parallel_jobs_match_a_sequential_run() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/nuc003");
    let ids = |jobs: &str| {
        let out = lint(&corpus, &["--format", "json", "--jobs", jobs]);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["line"].as_u64().unwrap(),
                    f["fingerprint"].as_str().unwrap().to_string(),
                )
            })
            .collect::<Vec<_>>()
    };
    let sequential = ids("1");
    assert_eq!(sequential.len(), 10);
    assert_eq!(ids("3"), sequential);
}

#[test]
fn filter_selects_matching_entry_points_only() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/nuc002");

    // Repeatable substring and glob filters.
    let out = lint(
        &corpus,
        &[
            "--format", "json", "--filter", "vuln_1", "--filter", "*vuln_2",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["summary"]["entry_points"], 2);
    assert!(
        report["summary"]["entry_points_filtered"].as_u64().unwrap() >= 8,
        "expected remaining entries to be filtered out: {report}"
    );
    assert_eq!(rule_ids(&report), ["NUC-002", "NUC-002"]);

    // So does --function, by exact name.
    let out = lint(&corpus, &["--format", "json", "--function", "vuln_1"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rule_ids(&report), ["NUC-002"]);
    let none = lint(&corpus, &["--function", "vuln"]);
    assert_eq!(none.status.code(), Some(1));
    assert!(
        stderr(&none).contains("--function matches no entry point: `vuln`"),
        "{}",
        stderr(&none)
    );

    // A pattern that matches no entry point is a mistake, not a clean run.
    for patterns in [&["does_not_exist"][..], &["vuln_1", "does_not_exist"][..]] {
        let args: Vec<&str> = patterns.iter().flat_map(|p| ["--filter", p]).collect();
        let none = lint(&corpus, &args);
        assert_eq!(none.status.code(), Some(1), "{patterns:?}");
        assert!(
            stderr(&none).contains("does_not_exist"),
            "{}",
            stderr(&none)
        );
        assert!(none.stdout.is_empty());
    }

    // Text output reports how many entry points were filtered out.
    let text_out = lint(&corpus, &["--filter", "vuln_1"]);
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains("entry points analyzed: 1") && text.contains("entry points filtered out:"),
        "unexpected text report:\n{text}"
    );
}

/// A division whose remainder is never bounded: NUC-002 on the hint call.
const UNBOUNDED_DIVISION: &str = "\
unconstrained fn divmod(n: u32, d: u32) -> (u32, u32) { (n / d, n % d) }
pub fn divide(n: u32, d: u32) -> u32 {
    // Safety: recombined below
    let (q, r) = unsafe { divmod(n, d) };
    assert(q * d + r == n);
    q
}
";
const CLEAN: &str = "pub fn double(x: Field) -> Field { x * 2 }\n";
const CHECK: &str = "\
pub fn check(n: u32, d: u32, q: u32, r: u32) {
    assert(q * d + r == n);
    assert(r < d);
}
";
/// `CHECK` without the remainder bound: the caller's hint is under-constrained.
const WEAK_CHECK: &str = "\
pub fn check(n: u32, d: u32, q: u32, r: u32) {
    assert(q * d + r == n);
}
";

/// A binary that divides through a hint and leaves the checking to `check`.
fn dividing_main(prelude: &str, check: &str) -> String {
    format!(
        "{prelude}unconstrained fn divmod(n: u32, d: u32) -> (u32, u32) {{ (n / d, n % d) }}
fn main(n: u32, d: u32) -> pub u32 {{
    // Safety: checked by {check}
    let (q, r) = unsafe {{ divmod(n, d) }};
    {check}(n, d, q, r);
    q
}}
"
    )
}

fn manifest(name: &str, kind: &str, dependencies: &str) -> String {
    format!("[package]\nname = \"{name}\"\ntype = \"{kind}\"\n[dependencies]\n{dependencies}\n")
}

fn write(dir: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
}

fn commit_all(dir: &Path) {
    if !dir.join(".git").exists() {
        git(dir, &["init", "-q"]);
    }
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-qm", "commit"]);
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Lint with JSON output and check the exit code against the findings.
fn lint_json(dir: &Path, extra: &[&str]) -> Value {
    let mut args = vec!["--format", "json"];
    args.extend_from_slice(extra);
    let out = lint(dir, &args);
    let report: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{extra:?}: {e}: {}", stderr(&out)));
    let expected = if rule_ids(&report).is_empty() { 0 } else { 2 };
    assert_eq!(out.status.code(), Some(expected), "{extra:?}: {report}");
    report
}

/// `--changed-since HEAD` must report exactly what a full run does.
#[track_caller]
fn assert_change_is_caught(dir: &Path, extra: &[&str], rules: &[&str]) {
    assert_eq!(rule_ids(&lint_json(dir, extra)), rules, "full run");
    let changed = [extra, &["--changed-since", "HEAD"]].concat();
    assert_eq!(rule_ids(&lint_json(dir, &changed)), rules, "changed only");
}

#[test]
fn changed_since_reports_findings_outside_the_changed_file() {
    // The hint is in main.nr, the assertion that goes away in checks.nr.
    let dir = tempdir("changed-helper");
    let main = dividing_main("mod checks;\n", "checks::check");
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("app", "bin", "")),
            ("src/main.nr", &main),
            ("src/checks.nr", CHECK),
        ],
    );
    commit_all(&dir);
    assert_change_is_caught(&dir, &[], &[]);
    write(&dir, &[("src/checks.nr", WEAK_CHECK)]);
    assert_change_is_caught(&dir, &[], &["NUC-002"]);

    // The hint's own function returns the values, so only its caller, in an
    // unchanged file, shows the finding.
    let dir = tempdir("changed-callee");
    let hints = "unconstrained fn divmod_hint(n: u32, d: u32) -> (u32, u32) { (n / d, n % d) }
pub fn divmod(n: u32, d: u32) -> (u32, u32) {
    // Safety: recombined and bounded
    let (q, r) = unsafe { divmod_hint(n, d) };
    assert(q * d + r == n);
    assert(r < d);
    (q, r)
}
";
    let api = "use crate::hints::divmod;
pub fn average(total: u32, count: u32) -> u32 {
    let (q, _) = divmod(total, count);
    q
}
";
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("math", "lib", "")),
            ("src/lib.nr", "mod hints;\nmod api;\n"),
            ("src/hints.nr", hints),
            ("src/api.nr", api),
        ],
    );
    commit_all(&dir);
    let weak = hints.replace("    assert(r < d);\n", "");
    write(&dir, &[("src/hints.nr", &weak)]);
    assert_change_is_caught(&dir, &[], &["NUC-002"]);

    // `--only-file` finds it too: the finding is in the file asked for.
    let only = lint_json(&dir, &["--only-file", "src/hints.nr"]);
    assert_eq!(rule_ids(&only), ["NUC-002"]);
}

/// A workspace: `app` (hint) depends on `chk` (assertions); `other` on neither.
fn workspace(name: &str) -> PathBuf {
    let dir = tempdir(name);
    write(
        &dir,
        &[
            (
                "Nargo.toml",
                "[workspace]\nmembers = [\"app\", \"chk\", \"other\"]\n",
            ),
            (
                "app/Nargo.toml",
                &manifest("app", "bin", "chk = { path = \"../chk\" }"),
            ),
            ("app/src/main.nr", &dividing_main("", "chk::check")),
            ("chk/Nargo.toml", &manifest("chk", "lib", "")),
            ("chk/src/lib.nr", CHECK),
            ("other/Nargo.toml", &manifest("other", "lib", "")),
            ("other/src/lib.nr", CLEAN),
            ("README.md", "circuits\n"),
        ],
    );
    commit_all(&dir);
    dir
}

#[test]
fn changed_since_follows_dependencies() {
    let dir = workspace("changed-dependency");

    // Nothing that can change a circuit: nothing is analyzed, and the report says so.
    write(
        &dir,
        &[("README.md", "changed\n"), ("app/NOTES.md", "new\n")],
    );
    let report = lint_json(&dir, &["--workspace", "--changed-since", "HEAD"]);
    assert_eq!(report["summary"]["entry_points"], 0);
    assert_eq!(report["summary"]["packages_skipped"], 3);
    assert_eq!(
        report["skipped_packages"],
        serde_json::json!(["app", "chk", "other"])
    );

    // A changed dependency affects its dependents, and nothing else.
    write(&dir, &[("chk/src/lib.nr", WEAK_CHECK)]);
    assert_change_is_caught(&dir, &["--workspace"], &["NUC-002"]);
    assert_change_is_caught(&dir.join("app"), &[], &["NUC-002"]);
    let report = lint_json(&dir, &["--workspace", "--changed-since", "HEAD"]);
    assert_eq!(report["skipped_packages"], serde_json::json!(["other"]));
    let text = lint(&dir, &["--workspace", "--changed-since", "HEAD"]);
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("packages skipped (not in the selected files or changes): other"));

    // The workspace manifest decides what is analyzed at all.
    git(&dir, &["checkout", "-q", "."]);
    write(
        &dir,
        &[(
            "Nargo.toml",
            "[workspace]\nmembers = [\"other\", \"chk\", \"app\"]\n",
        )],
    );
    let report = lint_json(&dir, &["--workspace", "--changed-since", "HEAD"]);
    assert_eq!(report["summary"]["packages_skipped"], 0);
}

#[test]
fn changed_since_counts_manifests_and_submodules() {
    // Only Nargo.toml changes, from a dependency that checks to one that does not.
    let dir = tempdir("changed-manifest");
    let main = dividing_main("", "chk::check");
    write(
        &dir,
        &[
            (
                "app/Nargo.toml",
                &manifest("app", "bin", "chk = { path = \"../v1\" }"),
            ),
            ("app/src/main.nr", &main),
            ("v1/Nargo.toml", &manifest("chk", "lib", "")),
            ("v1/src/lib.nr", CHECK),
            ("v2/Nargo.toml", &manifest("chk", "lib", "")),
            ("v2/src/lib.nr", WEAK_CHECK),
        ],
    );
    commit_all(&dir);
    let app = dir.join("app");
    write(
        &app,
        &[(
            "Nargo.toml",
            &manifest("app", "bin", "chk = { path = \"../v2\" }"),
        )],
    );
    assert_change_is_caught(&app, &[], &["NUC-002"]);

    // Only a submodule moves; git reports its directory, not its files.
    let dir = tempdir("changed-submodule");
    let library = dir.join("library");
    write(
        &library,
        &[
            ("Nargo.toml", &manifest("chk", "lib", "")),
            ("src/lib.nr", CHECK),
        ],
    );
    commit_all(&library);
    let app = dir.join("app");
    write(
        &app,
        &[
            (
                "Nargo.toml",
                &manifest("app", "bin", "chk = { path = \"chk\" }"),
            ),
            ("src/main.nr", &main),
        ],
    );
    git(&app, &["init", "-q"]);
    git(
        &app,
        &[
            "submodule",
            "--quiet",
            "add",
            library.to_str().unwrap(),
            "chk",
        ],
    );
    commit_all(&app);
    let report = lint_json(&app, &["--changed-since", "HEAD"]);
    assert_eq!(
        report["summary"]["packages_skipped"], 1,
        "unchanged submodule"
    );
    write(&app, &[("chk/src/lib.nr", WEAK_CHECK)]);
    assert_change_is_caught(&app, &[], &["NUC-002"]);
    git(&app.join("chk"), &["commit", "-qam", "weaken"]);
    assert_change_is_caught(&app, &[], &["NUC-002"]);
}

#[test]
fn changed_since_sees_files_git_does_not_list_plainly() {
    let dir = tempdir("changed-paths");
    let package = dir.join("circuité di prova");
    write(
        &package,
        &[
            ("Nargo.toml", &manifest("p", "lib", "")),
            ("src/lib.nr", CLEAN),
        ],
    );
    commit_all(&dir);
    let report = lint_json(&package, &["--changed-since", "HEAD"]);
    assert_eq!(report["summary"]["packages_skipped"], 1);

    // Quoted by git unless asked for NUL-separated names.
    write(&package, &[("src/lib.nr", UNBOUNDED_DIVISION)]);
    assert_change_is_caught(&package, &[], &["NUC-002"]);
    git(&dir, &["checkout", "-q", "."]);

    // Not tracked yet.
    write(
        &package,
        &[
            ("src/lib.nr", "mod new;\n"),
            ("src/new.nr", UNBOUNDED_DIVISION),
        ],
    );
    assert_change_is_caught(&package, &[], &["NUC-002"]);

    // Ignored, so git can never say whether it changed.
    write(
        &package,
        &[
            (".gitignore", "generated.nr\n"),
            ("src/lib.nr", "mod generated;\n"),
        ],
    );
    std::fs::rename(package.join("src/new.nr"), package.join("src/generated.nr")).unwrap();
    commit_all(&dir);
    assert_change_is_caught(&package, &[], &["NUC-002"]);

    // Outside the repository.
    let outside = tempdir("changed-outside");
    write(
        &outside,
        &[
            (
                "repo/Nargo.toml",
                &manifest("app", "bin", "chk = { path = \"../chk\" }"),
            ),
            ("repo/src/main.nr", &dividing_main("", "chk::check")),
            ("chk/Nargo.toml", &manifest("chk", "lib", "")),
            ("chk/src/lib.nr", WEAK_CHECK),
        ],
    );
    commit_all(&outside.join("repo"));
    assert_change_is_caught(&outside.join("repo"), &[], &["NUC-002"]);
}

#[test]
fn changed_since_takes_one_commit_and_no_git_options() {
    let dir = tempdir("changed-ref");
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("p", "lib", "")),
            ("src/lib.nr", CLEAN),
        ],
    );
    commit_all(&dir);
    write(&dir, &[("src/lib.nr", UNBOUNDED_DIVISION)]);
    let written = dir.join("written-by-git");
    let output_option = format!("--changed-since=--output={}", written.display());
    for bad in [
        &output_option,
        "--changed-since=--cached",
        "--changed-since=HEAD..HEAD",
        "--changed-since=no-such-ref",
        "--changed-since=",
    ] {
        let out = lint(&dir, &[bad]);
        assert_eq!(out.status.code(), Some(1), "{bad}");
        assert!(stderr(&out).contains("--changed-since"), "{}", stderr(&out));
    }
    assert!(!written.exists());
}

#[test]
fn changed_since_runs_in_full_when_the_policy_changed() {
    let dir = workspace("changed-policy");
    write(&dir, &[("noirspect.toml", "[noirspect]\n")]);
    commit_all(&dir);
    let config = dir.join("noirspect.toml");
    let args = [
        "--workspace",
        "--changed-since",
        "HEAD",
        "--config",
        config.to_str().unwrap(),
    ];
    let report = lint_json(&dir, &args);
    assert_eq!(report["summary"]["packages_skipped"], 3);
    write(
        &dir,
        &[("noirspect.toml", "[noirspect]\nenable = [\"NUC-007\"]\n")],
    );
    let report = lint_json(&dir, &args);
    assert_eq!(report["summary"]["packages_skipped"], 0);
}

/// Point the link `dir/link` at `target`, relative to the link itself.
#[cfg(unix)]
fn link(dir: &Path, link: &str, target: &str) {
    let link = dir.join(link);
    let _ = std::fs::remove_file(&link);
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, link).unwrap();
}

/// Both ends of each link are committed; only where the link points changes.
#[cfg(unix)]
#[test]
fn changed_since_follows_links() {
    let app = |dependency: &str| {
        manifest(
            "app",
            "bin",
            &format!("chk = {{ path = \"{dependency}\" }}"),
        )
    };
    let main = dividing_main("mod checks;\n", "checks::check");
    let dir = tempdir("changed-link");
    write(
        &dir,
        &[
            // The dependency `chk` is a link.
            (
                "dep/Nargo.toml",
                "[workspace]\nmembers = [\"app\", \"other\"]\n",
            ),
            ("dep/app/Nargo.toml", &app("../chk")),
            ("dep/app/src/main.nr", &dividing_main("", "chk::check")),
            ("dep/other/Nargo.toml", &manifest("other", "lib", "")),
            ("dep/other/src/lib.nr", CLEAN),
            ("dep/v1/Nargo.toml", &manifest("chk", "lib", "")),
            ("dep/v1/src/lib.nr", CHECK),
            ("dep/v2/Nargo.toml", &manifest("chk", "lib", "")),
            ("dep/v2/src/lib.nr", WEAK_CHECK),
            // The member `app` is a link.
            ("member/Nargo.toml", "[workspace]\nmembers = [\"app\"]\n"),
            ("member/v1/Nargo.toml", &manifest("app", "bin", "")),
            ("member/v1/src/main.nr", &main),
            ("member/v1/src/checks.nr", CHECK),
            ("member/v2/Nargo.toml", &manifest("app", "bin", "")),
            ("member/v2/src/main.nr", &main),
            ("member/v2/src/checks.nr", WEAK_CHECK),
            // The source directory is a link.
            ("sources/app/Nargo.toml", &manifest("app", "bin", "")),
            // The manifest is a link.
            ("manifest/app/src/main.nr", &dividing_main("", "chk::check")),
            ("manifest/v1.toml", &app("../../dep/v1")),
            ("manifest/v2.toml", &app("../../dep/v2")),
        ],
    );
    link(&dir, "dep/chk", "v1");
    link(&dir, "member/app", "v1");
    link(&dir, "sources/app/src", "../../member/v1/src");
    link(&dir, "manifest/app/Nargo.toml", "../v1.toml");
    commit_all(&dir);

    // Links that did not change do not get in the way of skipping.
    write(&dir, &[("dep/README.md", "changed\n")]);
    for (program, packages) in [("dep", 2), ("member", 1), ("sources/app", 1)] {
        let program = dir.join(program);
        let report = lint_json(&program, &["--workspace", "--changed-since", "HEAD"]);
        assert_eq!(report["summary"]["packages_skipped"], packages, "{report}");
    }

    for (path, target, program) in [
        ("dep/chk", "v2", "dep"),
        ("member/app", "v2", "member"),
        ("sources/app/src", "../../member/v2/src", "sources/app"),
        ("manifest/app/Nargo.toml", "../v2.toml", "manifest/app"),
        // The program directory itself is the link.
        ("member/app", "v2", "member/app"),
    ] {
        link(&dir, path, target);
        assert_change_is_caught(&dir.join(program), &["--workspace"], &["NUC-002"]);
        git(&dir, &["checkout", "-q", "."]);
    }

    // Started inside the linked directory, noirspect never sees the link.
    link(&dir, "member/app", "v2");
    let out = Command::new(env!("CARGO_BIN_EXE_noirspect"))
        .args(["lint", "--changed-since", "HEAD"])
        .current_dir(dir.join("member/app"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    git(&dir, &["checkout", "-q", "."]);

    // Git says nothing about links it ignores, here one behind another link.
    git(&dir, &["rm", "-q", "--cached", "dep/chk"]);
    write(&dir, &[(".gitignore", "/dep/chk\n/dep/local\n")]);
    commit_all(&dir);
    link(&dir, "dep/local", "v2");
    link(&dir, "dep/chk", "local");
    assert_change_is_caught(&dir.join("dep"), &["--workspace"], &["NUC-002"]);
}

#[cfg(unix)]
#[test]
fn changed_since_runs_in_full_when_a_link_to_the_policy_changed() {
    let dir = workspace("changed-policy-link");
    write(
        &dir,
        &[
            ("lenient.toml", "[noirspect]\nmin-severity = \"high\"\n"),
            ("strict.toml", "[noirspect]\nmin-severity = \"low\"\n"),
            (".gitignore", "local.toml\n"),
        ],
    );
    link(&dir, "noirspect.toml", "lenient.toml");
    link(&dir, "local.toml", "strict.toml");
    commit_all(&dir);
    let skipped = |config: &str| {
        let config = dir.join(config);
        let args = ["--workspace", "--changed-since", "HEAD", "--config"];
        let report = lint_json(&dir, &[&args[..], &[config.to_str().unwrap()]].concat());
        report["summary"]["packages_skipped"].as_u64().unwrap()
    };
    assert_eq!(skipped("noirspect.toml"), 3);
    // Git ignores this link, so it may have pointed elsewhere.
    assert_eq!(skipped("local.toml"), 0);
    link(&dir, "noirspect.toml", "strict.toml");
    assert_eq!(skipped("noirspect.toml"), 0);
}

#[test]
fn only_file_narrows_the_report_to_real_files() {
    let dir = tempdir("only-file");
    let is_zero = "unconstrained fn is_zero_hint(x: Field) -> Field { if x == 0 { 1 } else { 0 } }
pub fn bad_b(x: Field) -> Field {
    // Safety: one-sided is-zero
    let f = unsafe { is_zero_hint(x) };
    assert(x * f == 0);
    f
}
";
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("multi", "lib", "")),
            ("src/lib.nr", "mod a;\nmod b;\n"),
            ("src/a.nr", UNBOUNDED_DIVISION),
            ("src/b.nr", is_zero),
            ("src/unused.nr", CLEAN),
        ],
    );
    assert_eq!(
        rule_ids(&lint_json(&dir, &["--only-file", "src/a.nr"])),
        ["NUC-002"]
    );
    assert_eq!(
        rule_ids(&lint_json(&dir, &["--only-file", "src/b.nr"])),
        ["NUC-004"]
    );

    // A path that selects nothing is a mistake, not a clean run: a typo, a
    // directory, a file no `mod` declaration reaches; also next to a good one.
    for wrong in ["src/typo.nr", "src", "src/unused.nr"] {
        for args in [
            &["--only-file", wrong][..],
            &["--only-file", "src/a.nr", "--only-file", wrong][..],
        ] {
            let out = lint(&dir, args);
            assert_eq!(out.status.code(), Some(1), "{args:?}");
            assert!(stderr(&out).contains(wrong), "{}", stderr(&out));
        }
    }
}

/// A type inherits the default methods of a trait, and those belong to the
/// crate of the trait: the standard library or a dependency.
#[test]
fn inherited_trait_methods_are_no_obstacle() {
    let dir = tempdir("inherited-methods");
    write(
        &dir,
        &[
            (
                "app/Nargo.toml",
                &manifest("app", "lib", "dep = { path = \"../dep\" }"),
            ),
            (
                "app/src/lib.nr",
                "use dep::shapes::nested::Shape;
use std::hash::Hasher;

pub struct Square { side: Field }

impl Shape for Square {
    fn area(self) -> Field { self.side * self.side }
}

impl Hasher for Square {
    fn finish(self) -> Field { self.side }
    fn write(&mut self, input: Field) { self.side += input; }
}

pub mod local {
    pub trait Named {
        fn name(self) -> Field;
        fn name_ref(&self) -> Field { (*self).name() }
    }
    impl Named for super::Square {
        fn name(self) -> Field { self.side + 1 }
    }
}
",
            ),
            ("dep/Nargo.toml", &manifest("dep", "lib", "")),
            (
                "dep/src/lib.nr",
                "pub mod shapes {
    pub mod nested {
        pub trait Shape {
            fn area(self) -> Field;
            fn double_area(self) -> Field { self.area() * 2 }
        }
    }
}
",
            ),
        ],
    );
    let report = lint_json(&dir.join("app"), &[]);
    // `area`, `finish` and `name`; the inherited methods have no caller.
    assert_eq!(report["summary"]["entry_points"], 3, "{report}");
}

#[test]
fn filter_matches_generic_functions_by_path() {
    let dir = tempdir("filter-generic");
    let generic = "unconstrained fn divmod(n: u32, d: u32) -> (u32, u32) { (n / d, n % d) }
pub fn verify<let N: u32>(xs: [u32; N], d: u32) -> u32 {
    let mut acc = 0;
    for i in 0..N {
        // Safety: recombined below
        let (q, r) = unsafe { divmod(xs[i], d) };
        assert(q * d + r == xs[i]);
        acc += q;
    }
    acc
}
pub fn caller(xs: [u32; 2], d: u32) -> u32 { verify(xs, d) }
";
    // A clean generic function of the same name must not stand in for it.
    let other = "pub fn verify<let N: u32>(xs: [u32; N]) -> u32 { xs[0] }
pub fn caller(xs: [u32; 2]) -> u32 { verify(xs) }
";
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("gen", "lib", "")),
            ("src/lib.nr", "mod a;\nmod my_mod;\n"),
            ("src/a.nr", other),
            ("src/my_mod.nr", generic),
        ],
    );
    for pattern in [
        "my_mod::verify",
        "gen::my_mod::verify",
        "*::my_mod::ver*",
        "verify",
    ] {
        let report = lint_json(&dir, &["--filter", pattern]);
        assert_eq!(rule_ids(&report), ["NUC-002"], "{pattern}");
    }

    // A binary starts from `main` only, so a library path cannot match.
    let out = lint(&example("vulnerable"), &["--filter", "checks::check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("--entry all"), "{}", stderr(&out));
}

#[test]
fn worker_that_cannot_start_is_an_error() {
    let dir = tempdir("worker-start");
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("p", "lib", "")),
            ("src/lib.nr", UNBOUNDED_DIVISION),
            // Too long for any command line, so the worker cannot be started.
            (
                "policy.toml",
                &format!(
                    "[noirspect]\nfilter = [\"{}divide\"]\n",
                    "*".repeat(3 << 20)
                ),
            ),
        ],
    );
    let policy = dir.join("policy.toml");
    let args = ["--config", policy.to_str().unwrap()];
    let out = lint(&dir, &args);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("cannot start worker"),
        "{}",
        stderr(&out)
    );
    // The same run without workers finds the bug.
    let out = lint(&dir, &[&args[..], &["--entry-timeout", "0"]].concat());
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn filtered_run_does_not_hide_a_new_finding_behind_the_baseline() {
    let dir = tempdir("filter-baseline");
    write(
        &dir,
        &[
            ("Nargo.toml", &manifest("p", "lib", "")),
            ("src/lib.nr", UNBOUNDED_DIVISION),
        ],
    );
    let baseline = dir.join("baseline.json");
    let baseline = baseline.to_str().unwrap();
    lint(&dir, &["--format", "json", "--output", baseline]);
    let accepted = lint_json(&dir, &["--baseline", baseline, "--filter", "divide"]);
    assert_eq!(accepted["summary"]["baselined"], 1);

    // A second function with the very same hint line, not in the baseline.
    let copy = UNBOUNDED_DIVISION
        .replace("divide", "second")
        .lines()
        .skip(1)
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    write(
        &dir,
        &[("src/lib.nr", &format!("{UNBOUNDED_DIVISION}{copy}"))],
    );
    assert_eq!(
        rule_ids(&lint_json(&dir, &["--baseline", baseline])),
        ["NUC-002"]
    );
    let filtered = lint_json(&dir, &["--baseline", baseline, "--filter", "second"]);
    assert_eq!(rule_ids(&filtered), ["NUC-002"]);
}

/// The Action's `args` input is split like a shell would, without expansion.
#[cfg(unix)]
#[test]
fn action_splits_quoted_arguments() {
    use std::os::unix::fs::PermissionsExt;
    let action =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("action.yml")).unwrap();
    let step = &action[action.find("- name: Run noirspect").unwrap()..];
    let script: String = step[step.find("run: |\n").unwrap() + 7..]
        .lines()
        .take_while(|l| l.is_empty() || l.starts_with("        "))
        .map(|l| format!("{}\n", l.get(8..).unwrap_or_default()))
        .collect();
    let dir = tempdir("action-args");
    write(
        &dir,
        &[
            (
                "bin/noirspect",
                "#!/bin/bash\nprintf '[%s]\\n' \"$@\" > args.txt\n",
            ),
            ("vuln_file", ""),
        ],
    );
    let stub = dir.join("bin/noirspect");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run = |extra: &str| {
        let _ = std::fs::remove_file(dir.join("args.txt"));
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let out = Command::new("bash")
            .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &script])
            .current_dir(&dir)
            .env("PATH", path)
            .env("RUNNER_TEMP", &dir)
            .env("GITHUB_OUTPUT", dir.join("output"))
            .env("PROGRAM_DIR", ".")
            .env("SARIF_FILE", "out.sarif")
            .env("CHANGED_ONLY", "false")
            .env("EXTRA_ARGS", extra)
            .output()
            .expect("run the action step");
        let args = std::fs::read_to_string(dir.join("args.txt")).unwrap_or_default();
        let extra: Vec<String> = args.lines().skip(7).map(str::to_string).collect();
        (out.status.code(), extra)
    };
    assert_eq!(
        run("--workspace --filter '*::check_*' --only-file \"my circuits/a.nr\""),
        (
            Some(0),
            [
                "[--workspace]",
                "[--filter]",
                "[*::check_*]",
                "[--only-file]",
                "[my circuits/a.nr]"
            ]
            .map(String::from)
            .to_vec()
        )
    );
    // No file name expansion, several lines, nothing at all.
    assert_eq!(
        run("--filter vuln_*\n--workspace\n").1,
        ["[--filter]", "[vuln_*]", "[--workspace]"]
    );
    assert_eq!(run(""), (Some(0), vec![]));
    assert_eq!(run("  \n"), (Some(0), vec![]));
    // An unbalanced quote stops the step instead of dropping arguments.
    assert_eq!(run("--filter 'oops"), (Some(1), vec![]));
}

#[test]
fn rules_command_lists_catalogue() {
    let out = noirspect(&["rules"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 9);
    assert!(text.contains("NUC-007\tmedium\toff\tNarrowing cast of an unchecked Field"));
}

fn tempdir(name: &str) -> PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            if entry.file_name() == "target" {
                continue;
            }
            std::fs::create_dir_all(&target).unwrap();
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn version_names_the_pinned_nargo_release() {
    let out = noirspect(&["--version"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(&format!("(nargo {})", noirspect::report::NOIR_VERSION)));
    // Every compiler crate in Cargo.toml must be pinned to that same release.
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let tag = format!("tag = \"v{}\"", noirspect::report::NOIR_VERSION);
    let pinned: Vec<&str> = manifest
        .lines()
        .filter(|l| l.contains("noir-lang/noir"))
        .collect();
    assert!(!pinned.is_empty());
    for line in pinned {
        assert!(line.contains(&tag), "{line} is not pinned to {tag}");
    }
}
