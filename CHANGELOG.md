# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

- Install with Homebrew: `brew install liam-g/tap/noirspect`. The formula lives in
  [Liam-G/homebrew-tap](https://github.com/Liam-G/homebrew-tap) and replaces the
  template in `packaging/homebrew`.

## 0.4.1 - 2026-12-30

**Upgrade if you use `changed-only` or `--changed-since`.** In 0.4.0 both could
hide findings: a pull request that removed an assertion could pass with exit
code `0` although a full run reported a high-severity finding. If you relied on
them with 0.4.0, run `noirspect lint --workspace` once in full.

Fixed, incremental and filtered runs:

- `--changed-since` and the Action's `changed-only` now select every package the
  change can affect, dependents included, and analyze and report it in full.
  0.4.0 dropped findings located in unchanged files, never started from
  functions in unchanged files, and did not notice changes to `Nargo.toml`,
  submodules, untracked files and paths with non-ASCII characters. A changed
  policy file, baseline or symbolic link makes the run a full one.
- `--changed-since` takes one commit. Git options and ranges (`A..B`) are
  rejected; 0.4.0 passed `--output=FILE` on to git.
- `--only-file` finds problems in the given files that only show from callers in
  other files.
- `--filter` matches generic functions by their full path, as documented.
- A `--filter`, `--function` or `--only-file` that matches nothing exits with `1`
  instead of `0`.
- A worker process that cannot start ends the run with `1` instead of leaving
  its entry points out of a clean report.
- With `--filter` or `--function`, a new finding on a line that also appears
  elsewhere in the file is no longer taken for the one in the baseline.
- The Action's `args` input honours quotes, and does not expand `*`.
- Reports list the packages that were skipped (`skipped_packages` and
  `summary.packages_skipped` in JSON).

Fixed, false positives that 0.4.0 introduced on sound circuits:

- NUC-001 no longer flags hints tied to an input by checked subtractions.
- NUC-003 reads upper bounds written as `hi <= C`, `C - hi` or a range check of
  `C - hi`, and stays quiet when the high limbs are bounded together.
- NUC-009 takes the direction of a checked subtraction from the whole
  difference, so `1 - (x - 2 * h)` and `2 * r - (y - r * r)` count as the second
  bound.

Also:

- The nargo-watch workflow compares with the latest stable release instead of
  the latest nightly.
- The recall table in the README was measured again with nargo 1.0.0-rc.5. The
  compiler reports fewer of the mutants than the table said, and two mutants of
  a look-alike that is new in this version are missed by both tools.
- The README no longer offers Homebrew as a way to install: the formula in
  `packaging/homebrew` is a template, there is no tap yet.
- Release binaries carry a build provenance attestation (`gh attestation verify`).

## 0.4.0 - 2026-12-29

- Add incremental and filtered analysis flags for fast local iteration and PR CI:
  - `--filter <PATTERN>` (repeatable substring or `*`/`?` glob filter on entry
    point names or `package::entry` paths);
  - `--only-file <PATH>` (repeatable) and `--changed-since <GIT_REF>` (uses
    `git diff --name-only <REF> -- '*.nr'`) to skip untouched packages and entry
    points before SSA lowering;
  - text and JSON reports now include how many entry points were filtered out,
    and runs where no `.nr` files match exit cleanly with `0`.
- Close all three previously missed under-constrained mutants from the mutation
  recall suite (0 of 71 under-constrained mutants now missed by both noirspect
  and the compiler, with 0 false positives across 50 look-alikes and all 465
  entry points of the Noir standard library):
  - **NUC-001** now detects disconnected hint subgraphs whose constraints only
    reference constants and other hints without ever tying back to any circuit
    input (such as a decomposition whose recombination check is deleted while
    its borrow/modulus check remains).
  - **NUC-003** now verifies exact combined limb bounds against the BN254 field
    modulus and requires every limb—not just the top limb—to participate in the
    modulus check when the combined range reaches `p`, catching half-deleted
    modulus checks while staying quiet on strict top-limb bounds (`hi < PHI`).
  - **NUC-009** now recognizes checked unsigned subtractions (`a - b`) as
    implicit directional bounds (`a >= b`), catching hints constrained only by
    an underflow check (such as `let _rest = x - 2 * h;` without bounding `rest`).
- Expand the seeded corpus to 55 vulnerable circuits and 50 correct look-alikes
  covering the three newly caught patterns.
- Add `changed-only` input to the composite GitHub Action (`action.yml`) to pass
  `--changed-since` against the PR base commit automatically.
- Add a weekly `.github/workflows/nargo-watch.yml` workflow that checks
  `noir-lang/noir` releases against the pinned tag in `Cargo.toml` and opens or
  updates a tracking issue when a newer `nargo` release is available.
- Add a Homebrew formula template at `packaging/homebrew/noirspect.rb`.

## 0.3.0 - 2026-10-20

- Support nargo 1.0.0-rc.5 (was 1.0.0-beta.26). `noirspect --version` names
  the supported release, and a test keeps it in step with the pinned compiler
  crates.
- NUC-003 now also reports limbs that each fit their width but together reach
  past the field modulus, such as two 128-bit halves of a `Field`: `x` and
  `x + p` then both decompose. A comparison with the modulus, as in
  `std::field::bn254::decompose`, satisfies the rule.
- NUC-006 now also reports permutation checks that are too weak: hinted
  indices that may repeat (`s[i] == a[idx[i]]` with nothing showing the
  indices are distinct), and power sums that cannot pin the multiset (the sum
  and the sum of squares for four elements).
- NUC-009 now also reports a result pinned to one of several inputs but
  compared with only some of them: `(m == a) | (m == b)` with `m >= b` alone
  lets the maximum of 7 and 3 be 3.
- In library mode, NUC-001 no longer reports a hint result that is returned
  for the caller to check, like the other rules.
- Analyze generic functions that take `&mut` parameters through their
  instances. The compiler's in-place array write pass asserts that no memory
  is left, which fails when such an instance stands in for `main`; noirspect
  skips that pass for instances. Values that still pass through memory are
  not followed, which can hide a finding but never adds one. The standard
  library goes from 28 skipped entry points to 10.
- Count a constant upper bound as a range check: an asserted `x < C`, and a
  read from a fixed-size array at index `x`, which ACIR bounds checks. Lookup
  tables used as range checks (as in sha512) no longer raise NUC-003.
- NUC-008 skips `#[test]` functions, which are never part of a circuit.
- Give workers time to check and plan a large crate before their first entry:
  three times what the parent took, plus 30 seconds, instead of one entry's
  budget. Every entry of Aztec's private kernel library was skipped before.
- Fix the seeded suite. An audit found four look-alikes that were themselves
  under-constrained, and one that rejected honest inputs:
  - two hinted index maps without a distinctness check, two power sums for
    four elements, and two 128-bit halves past the modulus are now vulnerable
    cases, with sound look-alikes next to them;
  - a product check at a constant challenge now derives the challenge from a
    hash of both arrays;
  - a minimum check that underflowed when `b < a` now compares as `Field`.
- Run the seeded suite with nargo in CI: every look-alike accepts honest
  inputs, and `tests/exploits` shows a wrong witness accepted by each new
  vulnerable case and rejected by its fix.

## 0.2.1 - 2026-10-19

- Fix memory exhaustion on very large circuits. A package with benchmark
  circuits of tens of thousands of hints and over a million SSA instructions
  made 0.2.0 grow past 19 GiB and get killed by the operating system:
  - on Linux each worker gets a share of memory; an entry that outgrows it is
    stopped and retried at the end on its own, with most of the free memory;
  - workers are replaced after 256 entries, or once they have grown 2 GiB
    since loading the crate, because the compiler keeps memory from every
    entry it lowers;
  - leaf sets are shared between values and summarized past 64 leaves, and
    each hint's forward slice (bounded to 5,000 values) is computed when its
    rules run instead of all at once. Summaries and bounded slices can only
    hide a finding, never add one.
- Make `--entry-timeout` the total time an entry may take, including a first
  attempt that was stopped for memory.
- Decide whether a library function returns an unchecked value with a forward
  walk from that value, so large returned arrays no longer hide findings.

## 0.2.0 - 2026-10-19

- Add NUC-009 One-directional bound: hint results tied to their inputs only by
  comparisons in one direction (a square root checked with `r * r <= y` alone).
- Report the other half of the is-zero bug in NUC-004: `x * inv == 1 - flag`
  without `x * flag == 0`.
- Add `--baseline REPORT` to leave out findings already in an earlier JSON
  report. Findings carry a fingerprint that survives edits to other lines.
- Add `--jobs N` to compile entry points in parallel worker processes
  (default: CPU count, at most 4; each worker holds its own copy of the crate).
- Publish prebuilt binaries for Linux (x86_64, arm64) and macOS (arm64) with
  every release; the GitHub Action downloads and verifies them instead of
  compiling noirspect, and falls back to `cargo install` elsewhere.
- Fix `action.yml`, which was not valid YAML in 0.1.0.
- Analyze functions that take references or vectors through their instances in
  callers instead of skipping them.
- Skip functions with function-typed parameters, whose checks are invisible
  when the closure is not known.
- Recognize multi-limb remainder bounds (bignum `validate_gt`) in NUC-002.
- Limit NUC-007 to source-level `Field as uN` casts, not truncations the
  compiler inserts for signed arithmetic.
- Bound the depth of linear-form expansion so very long addition chains cannot
  overflow the stack.

## 0.1.0 - 2026-10-18

- Load Nargo packages and workspaces through the Noir compiler's own crates,
  pinned to nargo 1.0.0-beta.26, and analyze the optimized SSA it produces.
- Analyze `main` for binaries; for libraries, every concrete function and every
  instantiation of a generic function found in the crate (tests included).
- Add rules NUC-001 to NUC-008 (NUC-007 off by default).
- Add text, JSON and SARIF 2.1.0 output with hint and weak-check locations.
- Add `--min-severity`, `--disable`, `--enable`, `--config` policy files and
  `// noirspect-ignore` suppression comments.
- Lower entry points in worker processes with a per-entry time budget
  (`--entry-timeout`), so one slow function cannot stall a CI run.
- Add a seeded suite of 42 vulnerable circuits and 40 correct look-alikes.
- Add a composite GitHub Action that uploads findings to code scanning.
