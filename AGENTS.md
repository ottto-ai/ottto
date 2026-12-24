# Working in Ottto

- Follow [CONTRIBUTING.md](CONTRIBUTING.md). The root Cargo workspace owns
  runtime/CLI/protocol; `crates/Cargo.toml` owns connector SDK/testkit. Check both
  only when the change affects both.
- Daemon (`crates/ottto-service`) work: read [its ARCHITECTURE.md](crates/ottto-service/ARCHITECTURE.md) first.
- Record lasting design in `docs/` or a crate's `ARCHITECTURE.md`, written for
  readers of the current code. Dated session, review or rollout notes do not
  belong in this repository.
- Make small, cohesive changes. Read callers and state ownership first; separate
  mechanical refactoring from behavior changes. Use private modules and narrow
  interfaces; preserve public paths. File length alone does not justify a split.
- Preserve CLI/wire contracts, canonical bytes/hashes, persisted formats, and
  account attribution. Preserve lock and side-effect ordering, credential/privacy
  protections, and checkpoint/receipt/retry/recovery semantics unless the task
  explicitly changes them. Keep manifests and lockfiles unchanged unless needed.
- Daemon file layout (see "Module map: `src/`" and "Layout and naming rules" in its
  ARCHITECTURE.md): put new code under the existing module it belongs to, never as a
  new file directly in `src/`, `snapshots/` or `snapshot_sync/` (a genuinely new top-level
  feature gets its own folder in its own commit; see rule 1). Name a file for what it does
  now (no ticket or phase codes) and start a production file with a `//!` line. Use `foo.rs` + `foo/`; no
  `mod.rs`, no new `#[path]` or `include!`. Tests go in `foo/tests.rs` or
  `foo/tests/<topic>.rs` (a short inline `mod tests` is fine). No new glob imports outside test modules. A move is its own PR
  (`Move-only:` or `File-move:`), never mixed with a logic change.
- Before consolidating similar code, compare preconditions and failure handling.
  Repeated boundary checks and distinct settlement outcomes may be intentional.
- Coordinate with existing owners before editing shared files. For authorized
  parallel work, use disjoint ownership and one integration owner. Preserve
  unrelated working-tree changes.

# Checks and tools

- Keep public files standalone and free of secrets, customer data, private repo
  references, and operator paths; `scripts/public_repo_secret_scan.sh` enforces
  the committed `public-export/deny-patterns.tsv` policy.
- `PUBLIC_EXPORT_MANIFEST.json` is derived from the commit tree
  (`scripts/public_repo_manifest.sh --facts`); never commit it, and resolve a
  conflict on it with `git rm PUBLIC_EXPORT_MANIFEST.json`. Run the relevant
  surface/contract checks when their inputs change.
- Use existing Cargo tooling and CI. Establish an affected baseline once, run
  compile/focused tests per code patch, then existing formatting, Clippy, and
  changed-crate tests at integration. See [.github/workflows/ci.yml](.github/workflows/ci.yml)
  for exact commands. Report failures and concrete unverified limits.
- Add regression tests for changed decisions, not tests that mirror unchanged
  code. Preserve test discovery, fixtures, platform gates, and environment
  isolation when moving tests. Update source-path validators without weakening them.
- Locally, check and test only the crates you changed (`cargo check|test -p <crate>`).
  Full-workspace `cargo build`/`cargo test` runs only in GitHub CI: push a PR and
  read its result. Coordinate heavy local builds.
- Iterate on CI, not on the local machine. A local `cargo check -p ottto-service`
  takes several GB of memory and every core for minutes, and many agents may
  share one machine. For compile and test feedback, push a branch and run the
  free Linux lane on it: `gh workflow run linux-tests.yml --ref <branch>`, then
  read `Rust tests (Linux)`. Pull-request runs use no macOS runner either: the
  macOS child of `Rust contracts` runs only in the merge queue (for a change to
  macOS code), on manual dispatch and in the daily `main` cache refresh; every
  other change gets its Mac run on `main` after the merge (`mac-main.yml`). Build locally only when
  no CI path works: one changed crate, one build at a time, on an idle machine,
  and say why in your report. Linux unit-test builds also run the heap-layout
  (`layout_supported()`) paths; macOS APIs, tools and `cfg(target_os = "macos")`
  tests still run on the Mac. The queue's `Rust contracts` verdict requires the
  full Ubuntu runtime suite on the merged SHA, and the selected macOS tests too
  when `scripts/ci_mac_needed.py` finds macOS code in the change: a path in
  `scripts/ci_macos_paths.txt`, or a changed function or item that is macOS-only,
  branches on the OS or names an Apple facility. Add new native files to that
  list; when in doubt, add the path.
- A red `Mac tests on main` job means `main` already has the failing change: fix
  it or revert it before other work. When the job says that GitHub had no hosted
  Mac, nothing failed; start it again with `gh run rerun <id>`. A release tag needs
  a green macOS run on its exact commit
  (`scripts/macos_release_source_check.sh mac-run <commit>`).
- CI runs on ready pull requests. Draft pushes start no jobs; marking the PR
  ready (the merge guard does) starts both workflows. For feedback on a draft,
  dispatch `linux-tests.yml` on its branch. Do not also start Public CI by
  hand on a branch whose ready PR is open and mergeable. GitHub starts no pull-request
  run while a PR has merge conflicts (`gh pr view <n> --json mergeable`): rebase
  onto `main` and push. Start Public CI by hand (`workflow_dispatch`) only for a
  `main` commit with no push run, a branch with no PR (for example a red-test
  proof), a dispatch-only job the branch adds, or macOS evidence before you
  enqueue a change with macOS-only risk (native code, clippy `-D warnings`,
  macOS-only tests, `scripts/mac_batch.py detect` exit 10): `gh workflow run ci.yml
  --ref <branch>`. Every macOS dispatch (full or `rust_test_filter` partial) and
  the Linux `money_equivalence` dispatch run once per head and only after `Rust tests (Linux)` is
  green on that head (the `Linux green first` job fails the dispatch otherwise);
  never restart a run because it is queued. A `linux-tests.yml` dispatch on a head
  that already passed or is still running skips its jobs. Do not put `[skip ci]` in PR commits. Merge
  only after a green pull-request run on the final head.
- Several PRs waiting for macOS evidence share one run:
  `scripts/mac_batch.py plan <pr> <pr>...` merges their heads onto `main` in
  memory and names conflicting pairs; `dispatch --gate <script>` pushes a
  temporary `mac-batch/*` branch and starts one `ci.yml` run after the gate says
  go; `report --run <id> --delete-branch` maps failing tests to PRs, and also
  reads a merge-queue run (a train PR's members are its `train: merge #<n>`
  commits). `detect <pr>`
  tells from the diff alone whether a PR needs macOS evidence (exit 10).
- Merge-queue and dispatch test runs retry flakes; pull-request runs never do.
  `scripts/ci_runtime_tests.py --retry-failed 1` re-runs up to 3 failed tests
  per job (each Linux shard is a job) alone, once each, after the suite, within
  an 8 min budget. A test that passes then prints `FLAKY`,
  appears in the step summary and a `flaky-tests-*` artifact, and no longer
  fails the run. Money suites (and any module that uses the money oracle), the
  layout receipt and clippy are never retried, nor is a crashed test binary.
  `mac_batch.py report` lists FLAKY tests without blaming a PR, and a FLAKY
  macOS-only test is not evidence for its PR. The daily `Flaky test report` job
  (`scripts/flaky_tests.py`) warns about any test that was flaky 3 or more times
  in 7 days: open an issue for that test's owner. A retry is not a fix.
- Merge only with `scripts/pr_merge_when_mac_green.sh <pr>`. It marks a draft
  ready, waits until the pull-request checks on the PR's head commit pass
  (`ci.yml`: `Public surface checks`, `Rust advisory audit`, `Dependency review`,
  with `Rust contracts` skipped on pull requests; `linux-tests.yml`: `Rust
  tests (Linux)`, `Rust format (Linux)`), and enqueues
  exactly that head. `main`'s ruleset requires `Rust contracts`, `Public surface
  checks` and `Rust advisory audit` in the merge queue. `gh pr checks` exit 0 is
  not evidence. The queue requires the Ubuntu job through `Rust contracts`, and
  the macOS job when the change touches macOS code.
  A manually started (`workflow_dispatch`) run tests only the branch head.
- The PR title becomes the squash subject on `main`: keep it a plain
  conventional title with no internal tracking tags. The guard refuses a title
  that matches the local deny list in `OTTTO_PR_TITLE_DENY_FILE` (default
  `${XDG_CONFIG_HOME:-~/.config}/ottto/pr-title-deny.ere`) when that file exists.
  It does the same for each line of the description with `OTTTO_PR_BODY_DENY_FILE`
  (default `pr-body-deny.ere` in the same folder).
- `main` has a merge queue: the guard enqueues the PR and waits for the merge (default timeout 2 h; rerunning it for a queued PR resumes the wait). The queue retests the PR on top of `main` and the PRs ahead of it, including the children of `Rust contracts` that the change needs; a PR that fails there is removed (exit 4, with the failing run): fix it, push and rerun the guard.
- The author merges its own reviewed, green, mergeable PR; no merge window, slot
  or extra approval is needed. Wait only for a real dependency or conflict, an
  explicit dated hold, or an announced release freeze.
- Use macOS for native behavior. Use synthetic fixtures rather than live
  credentials or provider accounts.
- No additional skill, dependency, coverage quota, report, or validation gate is
  required merely for refactoring. Use extra tooling only for a concrete need.
- Before handing off or merging substantive changes, the implementing agent runs
  the local [AutoReview workflow](agent-adapters/autoreview/SKILL.md) after relevant
  tests. Use one stable PR/task identity, standard review for ordinary behavior and
  strict for sensitive invariants. Cosmetic or purely mechanical changes may skip
  with a concrete reason; report skipped/unavailable review honestly.
