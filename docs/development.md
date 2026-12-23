# Development Guide

How to build and check Ottto locally. Start with
[CONTRIBUTING.md](../CONTRIBUTING.md) for how contributions work. Coding agents
working in this repository also follow the execution rules in
[AGENTS.md](../AGENTS.md).

## Prerequisites

- **macOS 14 or later on Apple silicon** for the full build and for anything
  that touches native macOS behavior (Keychain, launchd, app bundle, signing
  checks). The portable crates also build and test on Linux; see
  [Testing On Linux](#testing-on-linux).
- **Rust via rustup.** `rust-toolchain.toml` pins the Rust version and the
  `rustfmt` and `clippy` components, and CI uses the same file. rustup selects
  that toolchain automatically in this checkout; if it is not installed yet,
  run `rustup toolchain install` once from the repository root.
- Xcode Command Line Tools (`xcode-select --install`) on macOS.
- `jq` for schema and registry checks, `python3` for repository scripts, and
  `shellcheck` 0.11.0 if you change shell scripts.

Full macOS packaging (`scripts/macos_package.sh`: the app, DMG and release
archives) needs the Mac app's source, which isn't in this repository, so it is
maintainer-only. Developer ID-signed release artifacts also need signing
credentials. Contributors build and test the runtime crates with Cargo.

The Mac app's main executable is signed with one of two committed entitlement
files. Ad-hoc and preview builds use `Companion.entitlements.plist`, which may
grant Apple Events only. A Developer ID build uses
`Companion.release.entitlements.plist` (Apple Events, the app's App ID, its team
and one keychain access group) and embeds the committed Developer ID
provisioning profile `Signing/OtttoCompanion_DeveloperID.provisionprofile` at
`Contents/embedded.provisionprofile` before signing. Those restricted
entitlements need the profile, and macOS refuses to launch an app whose profile
does not authorize them, so the packager stops when either file is missing and
never falls back to the ad-hoc plist. Before embedding, the packager verifies
the CMS signature using macOS's Apple provisioning-profile trust policy and
checks the App ID, team, platform, profile type, keychain group and validity.
Before notarization it checks the signed entitlements and confirms the profile
lists the certificate that signed the app.
`syspolicy_check notary-submission` runs when it is available. After stapling,
`macos_notarize.sh` runs `syspolicy_check distribution`, and the stable release
gate repeats the signing and profile checks. The bundled CLI and service carry
no entitlements, and both checks confirm that. Sparkle's helpers keep their
existing signing: `Downloader.xpc` preserves its own entitlements, and none of
them receives the Companion's release entitlements.

Each signing step, and each check on the signed files that can stop
packaging, reports one status line,
`check: name=<check> result=<pass|fail|skipped>`, with an optional fixed
`reason=` and `detail=` (`scripts/macos_release_status.sh`). A packaging run
that stops on a failed step also reports
`check: name=package-phase result=fail reason=<phase>`. A failed removal of
its scratch folders is reported as `check: name=package-cleanup result=fail`,
alone when it is the only failure. The lines go to standard error, or to the
file descriptor in `OTTTO_STATUS_FD`.

## Two Workspaces

- The root `Cargo.toml` workspace holds the runtime: `ottto-cli`,
  `ottto-service`, `ottto-core`, and `ottto-protocol`.
- `crates/Cargo.toml` is a separate workspace for the connector SDK and
  testkit (`ottto-connector-sdk`, `ottto-connector-testkit`). Pass
  `--manifest-path crates/Cargo.toml` to work on it.

Check both only when your change affects both. Before changing
`crates/ottto-service`, read
[its ARCHITECTURE.md](../crates/ottto-service/ARCHITECTURE.md).

## Checks You Can Run

Run the smallest relevant set for what you changed. CI runs the full suite on
your pull request, and its results count as validation, so you do not need to
build or test the whole workspace locally; a full-workspace build needs several
GB of memory and takes minutes.

```bash
# Formatting (both workspaces)
cargo fmt --all --check
cargo fmt --manifest-path crates/Cargo.toml --all --check

# Lints for the crate you changed
cargo clippy -p <crate> --all-targets --locked -- -D warnings

# Tests for the crate you changed
cargo test -p <crate> --locked

# Connector packages: manifest and fixture contracts
cargo test --manifest-path crates/Cargo.toml -p ottto-connector-testkit --test first_party_sources --locked

# Schemas and the generated connector registry
jq empty connectors/registry.generated.json schemas/*.schema.json

# Public tree check (private paths, secret-like content, symlinks)
bash scripts/public_repo_secret_scan.sh

# Shell scripts you changed
shellcheck scripts/<script>.sh
```

For the connector SDK and testkit crates, add
`--manifest-path crates/Cargo.toml` to the clippy and test commands.

Release, installer, and supply-chain changes must also run the targeted
`scripts/test_*.sh` test for the script they change.

## Testing On Linux

Linux CI installs `libsqlite3-dev` and `zsh` and points `TMPDIR` at a private
(`0700`) directory reached through a symlink, because credential-path checks
reject world-writable ancestors such as `/tmp`. Do the same if you run tests on
Linux. Native macOS APIs and `cfg(target_os = "macos")` tests only run on a Mac.

## Tests And The Keychain

Service and CLI dev-dependencies enable core's `test-secret-store` feature. It
keeps test harnesses away from the host Keychain, even when fixture environment
overrides are absent. Core unit tests use the same isolation. Prefer scoped
file fixtures and clean them up; the fallback is a fresh private process-local
temporary directory. Never enable this feature for installed runtime binaries.

Use synthetic fixtures, never live credentials or provider accounts.

## What CI Runs

CI does not run on draft pull requests. On a pull request that is ready for
review, it runs on Linux:

- `Rust format (Linux)` and `Rust tests (Linux)`: formatting, Clippy with
  `-D warnings`, and the runtime and connector test suites;
- `Public surface checks`: schemas, the connector registry, shellcheck,
  repository script tests, and the public export and secret checks;
- `Rust advisory audit` and `Dependency review`.

The merge queue retests each queued pull request on top of `main`.
`Rust contracts` is the required verdict for the platform jobs on that
merge-group SHA. The Ubuntu job always runs. The macOS job runs before the
merge only when the change touches macOS code: the `macOS code changed` job runs
[`scripts/ci_mac_needed.py`](../scripts/ci_mac_needed.py) on the queue entry's
own diff, using the paths in
[`scripts/ci_macos_paths.txt`](../scripts/ci_macos_paths.txt) and the changed
Rust functions and items. If that job fails or gives no answer, the macOS job
runs. When it is skipped, `Rust contracts` passes on the Ubuntu result, and
[`mac-main.yml`](../.github/workflows/mac-main.yml) runs the same macOS job on
`main` after the merge.

`Mac tests on main` starts for every push to `main` and skips a commit the
queue already tested on a Mac. When GitHub has no hosted Mac, it tries again up
to three times; a test failure is not retried that way. A push that brings
several commits tests the last one, which contains the others. Read the
last job, `Mac tests on main`, not the run's own result: a try that got no Mac
leaves the run red even when the next try passed. When that job is red, it says
whether tests failed or no try got a Mac. Start such a run again with
`gh run rerun <id>` (all jobs, not only the failed ones). To test a commit from the middle of a
merged group, push a temporary branch that points at it, dispatch on that branch
(`gh workflow run mac-main.yml --ref <branch>`) and delete the branch when the
run has ended. A run always tests its own commit, and refuses one that is not on
`main`. Pushing or keeping such a branch starts nothing.

Ubuntu runs the runtime suite, doctests, connector tests, and
both format checks. The macOS job runs Clippy for both workspaces, macOS
surface checks, the layout receipt, and the runtime tests selected in
[`scripts/ci_macos_runtime_tests.txt`](../scripts/ci_macos_runtime_tests.txt).
Keep native watcher, APFS, and xattr assertions in that selection even when
the tests also run on Ubuntu. Before either workspace builds on the selected
Mac job, the source guard checks test bodies and direct unqualified calls to
same-file functions for OS-dependent cfgs. Add the test to the selection or
record a test-specific reason in
[`scripts/ci_macos_runtime_exclusions.txt`](../scripts/ci_macos_runtime_exclusions.txt)
when it has no Mac-specific assertion to cover. The daily cache refresh and ordinary full
dispatch still run the full Mac suite.

When both platforms run, the queue compares both jobs' executed IDs with the
unfiltered runnable Mac catalog; otherwise `Mac tests on main` makes the same
comparison against the queue's Ubuntu run. IDs include the workspace, Cargo target, and Rust test name. The
verifier prints the exact Linux-only IDs from the Ubuntu execution that are
absent from the Mac catalog. Mac-only runnable IDs must appear in the native
execution. Libtest's ignored tests keep their normal policy. Adding a new
Mac-only unit or integration test outside an existing selector requires a list
update. Adding a Mac-only doctest or connector test also requires expanding the
native execution scope before the queue can pass.

The same source guard also runs in `Public surface checks` on every pull
request (Linux, a few seconds), so a missing list entry fails there instead of
in the queue. It finds tests that compile only for macOS through a `cfg` on the
test, an enclosing module, the module declaration, or a file-level `#![cfg]`.
Such a test must be selected; an exclusion cannot cover it, because it never
runs on Ubuntu. Run `python3 scripts/ci_rust_coverage.py check-macos-selection`
to see the exact line to add.

For a same-SHA coverage and timing comparison, use a branch with a green Linux
run on its head and dispatch `gh workflow run ci.yml --ref <branch> -f rust_compare=true`.
The comparison adds one full Mac baseline and requires its executed IDs to
equal the split's combined coverage after excluding the listed Linux-only IDs.
Use the first attempt or rerun all jobs together so every coverage artifact
belongs to the same attempt. The exact commands are in
[.github/workflows/ci.yml](../.github/workflows/ci.yml) and
[.github/workflows/linux-tests.yml](../.github/workflows/linux-tests.yml).

## Landing Pull Requests

Run `scripts/pr_merge_when_mac_green.sh <pr-number> [<pr-number>...]` to wait
for the pull-request checks and land through the merge queue. Pass several PR
numbers in one invocation to enqueue them together. Each PR is enqueued as
soon as its own checks pass, so ready PRs can share a merge group while any
other PR continues waiting or fails independently.

For a batch, the guard prefixes its live output with the PR number and prints
a final result and exit code per PR. The batch exits 0 when all PRs merge.
Otherwise it returns the highest-priority failure in this order:
2 (usage), 7 (GitHub CLI error), 3 (refused), 4 (failed check or queue removal),
5 (head moved), 6 (timeout), then the first unexpected failure in input order.
