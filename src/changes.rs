//! Which packages a change in git can affect (`--changed-since`).
//!
//! A finding can appear in a file nobody touched: the hint sits in one file and
//! the assertion that checked it in another, possibly in another package. So a
//! change selects whole packages, together with every package that depends on
//! them. A file counts as unchanged only when git tracks it and reports no
//! difference; anything git cannot vouch for (untracked, ignored, outside the
//! repository) counts as changed, which costs time but never hides a finding.

use nargo::package::{Dependency, Package};
use nargo::workspace::Workspace;
use nargo_toml::get_package_manifest;
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct Changes {
    /// Paths that differ from the commit. A submodule is listed as its directory.
    changed: Vec<PathBuf>,
    /// Every file git tracks, those of submodules included.
    tracked: HashSet<PathBuf>,
    /// Something outside the packages changed that decides what is reported.
    everything: bool,
}

impl Changes {
    /// The difference between commit `git_ref` and the working tree of the
    /// repository that holds `program_dir`.
    pub fn since(program_dir: &Path, git_ref: &str) -> Result<Changes, String> {
        // `git diff A..B` ignores the working tree, so edits would go unseen.
        if git_ref.contains("..") {
            return Err(format!(
                "--changed-since takes one commit, not a range: {git_ref}"
            ));
        }
        let top = git(program_dir, &["rev-parse", "--show-toplevel"])?;
        let top = top.strip_suffix(b"\n").unwrap_or(&top);
        let top = PathBuf::from(os_string(top));
        let top = top.canonicalize().unwrap_or(top);
        let paths = |args: &[&str]| -> Result<Vec<PathBuf>, String> {
            Ok(git(&top, args)?
                .split(|byte| *byte == 0)
                .filter(|name| !name.is_empty())
                .map(|name| top.join(os_string(name)))
                .collect())
        };
        let changed = paths(&[
            "diff",
            "-z",
            "--name-only",
            // Both ends of a rename, not only the new name.
            "--no-renames",
            "--ignore-submodules=none",
            "--end-of-options",
            git_ref,
            "--",
        ])?;
        let tracked = paths(&["ls-files", "-z", "--recurse-submodules"])?
            .into_iter()
            .collect();
        Ok(Changes {
            changed,
            tracked,
            everything: false,
        })
    }

    /// Count every package as affected unless `path`, a file that decides what
    /// is reported (the policy, the baseline), is known to be unchanged.
    pub fn depend_on(&mut self, path: &Path) {
        self.everything |= !self.unchanged(path);
    }

    /// Whether git tracks `path` and neither it nor a directory above it changed.
    fn unchanged(&self, path: &Path) -> bool {
        path.canonicalize().is_ok_and(|path| {
            self.tracked.contains(&path) && !self.changed.iter().any(|c| path.starts_with(c))
        })
    }

    /// The members of `workspace` whose findings the change can affect, by
    /// root directory. `sources` are the source files of the workspace and all
    /// its dependencies, with links resolved.
    pub fn affected(&self, workspace: &Workspace, sources: &[PathBuf]) -> HashSet<PathBuf> {
        let everything = self.everything || !self.manifest_unchanged(&workspace.root_dir);
        // Files that exist now, and files the change deleted.
        let changed: Vec<&PathBuf> = sources
            .iter()
            .filter(|s| !self.unchanged(s))
            .chain(
                self.changed
                    .iter()
                    .filter(|c| c.extension().is_some_and(|e| e == "nr")),
            )
            .collect();
        workspace
            .into_iter()
            .filter(|p| everything || self.reaches(p, &changed, &mut HashSet::new()))
            .map(|p| p.root_dir.clone())
            .collect()
    }

    fn manifest_unchanged(&self, dir: &Path) -> bool {
        get_package_manifest(dir).is_ok_and(|manifest| self.unchanged(&manifest))
    }

    /// Whether `package` or anything it depends on has a changed source or manifest.
    fn reaches(
        &self,
        package: &Package,
        changed: &[&PathBuf],
        seen: &mut HashSet<PathBuf>,
    ) -> bool {
        if !seen.insert(package.root_dir.clone()) {
            return false;
        }
        !self.manifest_unchanged(&package.root_dir)
            || source_dir(package).is_none_or(|dir| changed.iter().any(|c| c.starts_with(&dir)))
            || package.dependencies.values().any(|d| match d {
                Dependency::Local { package } => self.reaches(package, changed, seen),
                // Pinned by its tag in a manifest, which was checked above.
                Dependency::Remote { .. } => false,
            })
    }
}

/// The directory whose `.nr` files make up `package`, with links resolved.
pub fn source_dir(package: &Package) -> Option<PathBuf> {
    package.entry_path.parent()?.canonicalize().ok()
}

fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git for --changed-since: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "--changed-since: git {} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

#[cfg(unix)]
fn os_string(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

/// A name that does not survive this matches no file, which then counts as changed.
#[cfg(not(unix))]
fn os_string(bytes: &[u8]) -> OsString {
    String::from_utf8_lossy(bytes)
        .replace('/', std::path::MAIN_SEPARATOR_STR)
        .into()
}
