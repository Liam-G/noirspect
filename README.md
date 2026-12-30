# noirspect

`noirspect` is a static analyzer that finds under-constrained values in
[Noir](https://noir-lang.org) zero-knowledge circuits: values the prover
supplies through an unconstrained (Brillig) hint that are checked, but not
checked strongly enough to pin them down. It is meant for Noir developers in
CI and for auditors reviewing Noir code.

It goes beyond the Noir compiler's built-in security passes, which catch hint
results that are never checked. noirspect looks for checks that are present
but weak, such as a division hint verified with `q * d + r == n` and no
`r < d`. The compiler accepts every bug in [`examples/vulnerable`](examples/vulnerable)
without a warning; noirspect reports all of them, with the line of the hint
and the line of the weak check.

## Quick start

Install the prebuilt binary for Linux (x86_64, arm64) or macOS (arm64) with
Homebrew, `brew install liam-g/tap/noirspect`, or download it from the
[latest release](https://github.com/Liam-G/noirspect/releases/latest). You can also
build from source with Rust 1.89 or newer. `nargo` is not needed either way:
noirspect builds the compiler crates of nargo 1.0.0-rc.5 into itself
(`noirspect --version` names the release).

```console
cargo install --locked --git https://github.com/Liam-G/noirspect --tag v0.4.1
noirspect lint --program-dir examples/vulnerable
echo $?  # 2: findings were reported

noirspect lint --program-dir examples/fixed
echo $?  # 0: clean
```

```text
[HIGH] NUC-002: Missing remainder bound
  at: src/main.nr:11:27
  see: src/main.nr:12:5 (recombined here without bounding the remainder)
  entry: vulnerable::main
  the remainder from `div_hint` is recombined as `q * d + r` but never checked to be less than the divisor
  fix: Add `assert(r < d)` next to the recombination check.
  docs: https://github.com/Liam-G/noirspect/blob/main/docs/rules/NUC-002.md
```

Write SARIF for GitHub code scanning, or JSON for other tools:

```console
noirspect lint --workspace --format sarif --output noirspect.sarif
```

## Rules

| Rule | Severity | Default | Flags |
|---|---|---|---|
| [NUC-001](docs/rules/NUC-001.md) Constant-only check | high | on | A hint result only ever compared to constants (`assert(ok)` on a "verify" hint) |
| [NUC-002](docs/rules/NUC-002.md) Missing remainder bound | high | on | `q * d + r == n` without `r < d` |
| [NUC-003](docs/rules/NUC-003.md) Unchecked decomposition | high | on | Bits or limbs recombined into an input without a range check to their width, or wide enough to wrap past the field modulus |
| [NUC-004](docs/rules/NUC-004.md) One-sided is-zero | high | on | Only one of `x * flag == 0` and `x * inv == 1 - flag` |
| [NUC-005](docs/rules/NUC-005.md) Unchecked index | medium | on | A hinted index whose element is never compared to the needle |
| [NUC-006](docs/rules/NUC-006.md) Half-checked sort | medium | on | A hinted sort checked for order but not permutation, or the reverse; hinted indices that may repeat; too few power sums |
| [NUC-007](docs/rules/NUC-007.md) Narrowing cast of an unchecked Field | medium | off | `x as u8` on a `Field` that is never range checked |
| [NUC-008](docs/rules/NUC-008.md) Empty safety comment | info | on | `// Safety:` comments that give no reason |
| [NUC-009](docs/rules/NUC-009.md) One-directional bound | medium | on | A hint bounded from one side only (`r * r <= y` for a square root), or a `max` compared with only some of its candidates |

`noirspect rules` prints the same list. Rules for Aztec contracts (note
ownership, nullifiers, private/public boundaries) are planned as a separate
pack.

## How it works

noirspect loads the package with nargo's own crates, so it analyzes exactly
the program the compiler builds. It runs the compiler's SSA optimization
pipeline (the stage where the compiler's own security checks run) and prints
the result with source locations. On that SSA it traces every value back to
the circuit inputs and hint results it was computed from, then matches each
rule against the constraints that touch a hint.

Entry points (`--entry`):

- **Binaries** (`auto`, the default): `main`.
- **Libraries** (`auto`): every constrained function, analyzed with its
  parameters as circuit inputs. Generic functions, and functions taking
  references or vectors, cannot be lowered on their own. noirspect analyzes
  each of their concrete instantiations, found in callers and `#[test]`
  functions. In library mode a value that is returned unchecked is not
  reported for NUC-001, NUC-002, NUC-003 and NUC-005, because the caller may
  check it.
- `all` applies the library behavior to binaries too; `main` analyzes `main` only.

Each entry point is compiled in a worker process with a time budget
(`--entry-timeout`, 120 seconds by default; 0 compiles in-process with no
limit), with up to `--jobs` workers at once (the CPU count, at most 4, by
default). An entry that runs over budget, or that the compiler cannot lower,
is listed as skipped in every report format rather than failing the run.

Some circuits need many gigabytes to compile. On Linux each worker gets a
share of memory (half the machine divided by `--jobs`); an entry that outgrows
it is stopped and retried at the end on its own, with most of the free memory
and whatever is left of its time budget. On very large circuits the analysis
summarizes values derived from more than 64 inputs and hints, which can hide
a finding but never adds one.

Use `noirspect ssa --program-dir DIR --function NAME` to see the SSA a rule
runs on.

## CI

The repository is a GitHub Action. It installs noirspect, uploads findings to
code scanning and fails the job on findings:

```yaml
jobs:
  noirspect:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: Liam-G/noirspect@v0.4.1
        with:
          program-dir: circuits
          args: --workspace
```

The Action downloads the release binary for the runner and checks its SHA-256
checksum; on other platforms it builds noirspect from source. SARIF paths are
relative to the directory noirspect runs in, so they resolve in code scanning
when `program-dir` is a subdirectory.

### Incremental PR analysis

Large Noir workspaces can take several minutes to analyze in full. On pull
requests the Action can leave out the packages the change cannot affect:

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0 # the base commit is needed to compare with
      - uses: Liam-G/noirspect@v0.4.1
        with:
          program-dir: circuits
          args: --workspace
          changed-only: "true"
```

`noirspect lint --workspace --changed-since origin/main` does the same locally.

A finding can appear in a file nobody touched, when an assertion elsewhere is
removed. So a change selects whole packages: those with a changed `.nr` file or
`Nargo.toml`, and every package that depends on them, submodules included. They
are analyzed and reported in full. Uncommitted and untracked files count as
changes, and so does anything git cannot compare: ignored files and
dependencies outside the repository. If the workspace manifest, the `--config`
file, the baseline or a symbolic link in the repository changed, every package is
analyzed. The reports list the packages that were skipped. When the change
affects none, noirspect exits with `0`; when git cannot find the commit it exits
with `1`, and the Action runs in full instead.

Do not use `changed-only` or `--changed-since` with 0.4.0, which could exit
with `0` although the change had introduced a finding.

### Narrowing a local run

```console
# Entry points by substring or glob, on their name or path (repeatable)
noirspect lint --workspace --filter my_mod::verify --filter '*::check_*'

# Only findings that involve these files (repeatable)
noirspect lint --workspace --only-file circuits/src/verify.nr
```

These two are for working on one part of a circuit, not for gating CI: what
they leave out is not reported. `--filter` starts from fewer functions, so it
misses what only shows from another caller. `--only-file` analyzes the packages
that contain the files and keeps the findings located in them or pointing to
them. A pattern or a path that matches nothing is an error (exit code `1`). A
binary package has one entry point, `main`, unless you add `--entry all`, and
generic functions are found where they are called.

### Adopting on existing code

Accept today's findings once, commit the report, and fail CI only on new ones:

```console
noirspect lint --workspace --format json --output noirspect-baseline.json
noirspect lint --workspace --baseline noirspect-baseline.json
```

A finding's fingerprint is its rule, its file and the text of the flagged line,
so edits elsewhere in the file keep it accepted. Changing the flagged line
itself makes it a new finding to review. Identical lines in one file are told
apart by counting their findings, which needs a full run: with `--filter` or
`--function`, a finding on such a line is reported even if it was accepted.

### Exit codes

The same as jwt-audit and oidc-audit:

| Code | Meaning |
|---:|---|
| `0` | No finding met the selected severity threshold. |
| `1` | The command or input was invalid (also a `--filter`, `--function` or `--only-file` that matches nothing), the package does not compile, or a worker process could not start. |
| `2` | One or more findings met the selected severity threshold. |

## Configuration

Use `--min-severity` for the CI threshold, `--disable RULE_ID` for reviewed
exceptions and `--enable NUC-007` for rules that are off by default. Shared
policy can live in TOML:

```toml
[noirspect]
format = "sarif"
min-severity = "medium"
disable = ["NUC-008"]
entry-timeout = 300
jobs = 4
baseline = "noirspect-baseline.json"
```

```console
noirspect lint --config noirspect.toml
```

Explicit options override the file; `--disable`, `--enable` and `--filter` add
to it.

Silence a reviewed finding on the line of the hint call, or the line above it:

```rust
// noirspect-ignore: NUC-005 the index is checked by the caller
let i = unsafe { find_hint(keys, key) };
```

`// noirspect-ignore` without a rule id silences every rule on that line.

## Evaluation

A linter is only kept switched on if its findings are usually real, so
precision is measured from the start.

**Seeded suite.** [`tests/corpus`](tests/corpus) holds 60 vulnerable circuits
and 57 correct look-alikes, at least 5 of each per rule. `cargo test` requires
every vulnerable circuit to be flagged with exactly its rule, and no
look-alike to be flagged at all. Both hold.

The suite is checked with nargo itself in CI. Every look-alike runs on honest
inputs, and [`tests/exploits`](tests/exploits) gets a wrong witness past five
of the vulnerable circuits and shows their fixes rejecting it: a wrong
quotient, a second decomposition past the modulus, a different multiset with
the same sum and sum of squares, a sort made of one repeated element, and a
"maximum" that is the smaller input. An audit for 0.3 found that four
look-alikes in earlier versions were themselves under-constrained; they are
now vulnerable cases that the rules flag, next to sound look-alikes.

**Mutation recall.** [`scripts/mutation_recall.py`](scripts/mutation_recall.py)
deletes one assertion at a time from the correct look-alikes of NUC-001 to
NUC-006 and NUC-009 and checks whether noirspect flags the mutant. Of 89
mutants, triaged by hand and with the compiler check of nargo 1.0.0-rc.5:

| Outcome | Mutants |
|---|---:|
| Flagged by noirspect | 68 |
| Not under-constrained: the deleted check was redundant or the value is free by design (7), or the hint result is returned for the caller to check (1) | 8 |
| Hint result no longer tied to the inputs, reported by the compiler | 3 |
| Hint result left with no constraint and no use, reported by neither | 8 |
| Missed by both | 2 |

The compiler reports an unconstrained hint result only if the circuit uses it:
each of the 8 is reported once the function returns the result. The 2 misses
are in a look-alike added in 0.4.1, two hints whose sum is fixed: without one of
the two comparisons between them, another split of the same sum is accepted, and
no rule looks for that. Earlier versions flagged 62 of 71 under-constrained
mutants (0.4.0), 52 of 64 (0.3), 31 of 44 (0.2) and 25 (0.1), each on the smaller
suite of its time.

**Real-world runs.** Run with all rules on, including NUC-007, on the Noir
standard library and every library in Noir's own external-library CI, at the
commits that CI pins.

| Package | Entry points | Skipped | Time |
|---|---:|---:|---:|
| Noir standard library (rc.5) | 465 | 10 | 4 s |
| noir_check_shuffle | 4 | 0 | 1 s |
| eddsa | 3 | 0 | 3 s |
| mimc | 3 | 1 | 1 s |
| schnorr | 6 | 0 | 1 s |
| noir_sort | 3 | 0 | 1 s |
| noir-edwards | 16 | 0 | 2 s |
| noir-bignum | 959 | 0 | 102 s |
| noir_bigcurve | 259 | 0 | 9.7 min |
| noir_base64 | 19 | 0 | 8 s |
| noir_string_search | 11 | 0 | 2 s |
| sparse_array | 18 | 0 | 1 s |
| noir_json_parser | 114 | 0 | 9.5 min |
| sha256 | 19 | 1 | 3 s |
| sha512 | 34 | 0 | 77 s |
| keccak256 | 9 | 0 | 1 s |
| poseidon | 76 | 4 | 9 s |
| Aztec protocol circuits: blob | 32 | 1 (over the time budget) | 5.5 min |
| Aztec protocol circuits: types | 572 | 7 | 75 s |
| Aztec protocol circuits: private kernel | 364 | 21 | 15.5 min |

Measured with 0.3.0 and the default `--jobs` (4) on a 14-core machine with
30 GB of memory. Skipped entry points are functions the compiler cannot lower
as an entry point on their own (loop bounds or array sizes that depend on a
parameter), or that ran over the time budget. Seven more libraries in that CI
list (zk_regex, web_authn, noir_jwt, zkemail, tdd and zkpassport's RSA and
ECDSA) do not compile with nargo 1.0.0-rc.5 at the pinned commits, with nargo
itself as with noirspect.

Findings in third-party code are triaged by hand and, when real, reported
privately to the maintainers first. Per-rule precision on public code will be
published here once those reports are resolved. The one measured so far:
NUC-007 reports 9 truncations in the standard library, all intended (wrapping
arithmetic), which is why it is off by default.

## Limitations

- noirspect supports exactly one nargo version per release (currently
  1.0.0-rc.5), because the compiler's internal crates change between releases.
  A package that requires a different compiler version may not compile.
- The analysis is heuristic. It recognizes specific weak-check patterns; a
  check written in an unusual form can be missed or mistaken for a bound. It
  does not prove circuits correct. For that, hand a flagged function to a
  solver-based tool such as [NAVe](https://arxiv.org/abs/2601.09372).
- In library mode, functions are analyzed without their callers, so a
  constraint a caller is expected to add is not seen.
- Functions taking function-typed parameters are not analyzed on their own,
  because a constraint passed in as a closure would be invisible.
- Contracts (`contract` packages, Aztec) are not analyzed yet.

## Prior art

| Tool | Approach | Relation to noirspect |
|---|---|---|
| [Noir compiler security passes](https://noir-lang.org/docs/noir/concepts/unconstrained) | Independent-subgraph and missing-Brillig-constraint checks | Catch hint results with no constraint at all; noirspect targets weak constraints and drops any rule the compiler starts covering |
| [Walnut noir-static-analyzer](https://github.com/walnuthq/noir-static-analyzer) | Clippy-style AST linter | Under-constraint analysis is on its roadmap |
| [NAVe](https://arxiv.org/abs/2601.09372) | SMT-based formal verification of ACIR | Complements noirspect: slower, but proves full constraint |
| [zkFuzz](https://arxiv.org/abs/2504.11961) | Fuzzing for under- and over-constrained circuits | Evaluated on Circom |
| [Circomspect](https://github.com/trailofbits/circomspect) | Static analysis passes for Circom | The model for noirspect, for a different language |

## Webcracy security tools

`noirspect` is part of the [Webcracy](https://webcracy.ch) open-source security
toolset, sharing the same exit-code convention (`0` clean, `1` error, `2`
findings) and text / JSON / SARIF report style:

- **[noirspect](https://github.com/Liam-G/noirspect)** — Static analyzer for under-constrained values in Noir zero-knowledge circuits
- **[jwt-audit](https://github.com/Liam-G/jwt-audit)** — Authorization-first JWT security auditor for pentests and CI
- **[oidc-audit](https://github.com/Liam-G/oidc-audit)** — Offline-first OAuth 2.0 and OpenID Connect configuration linter
- **[webauthn-audit](https://github.com/Liam-G/webauthn-audit)** — Offline-first security auditor for WebAuthn and passkey ceremonies
- **[tamarium](https://github.com/Liam-G/tamarium)** — Regression tests for Tamarin protocol verification models
- **[php2shell-audit](https://github.com/Liam-G/php2shell-audit)** — Non-destructive exposure scanner for PHP-core RCE vulnerabilities

## License

MIT. See [LICENSE](LICENSE).
