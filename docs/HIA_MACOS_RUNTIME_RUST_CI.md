# macOS ARM64 Runtime Rust qualification

The `hia-macos-runtime-ci.yml` workflow runs the repository's locked Rust
source gates on GitHub's `macos-26` ARM64 runner. It checks the actual machine
architecture and macOS major version before building. GitHub lists this label
as a standard ARM64 runner in its
[runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
and [published image inventory](https://github.com/actions/runner-images/blob/main/README.md).
The workflow requires macOS major version 26 and records the actual version.

This fills a specific gap in the private Mac observations. Four private
nextest attempts were cancelled externally during dependency compilation;
the last retained attempt ended with exit -15 after about 321 seconds and
started no tests. Successful formatting, checking, Clippy, native object
consumption and public MCP observations remain independent evidence. The
cancelled nextest attempts remain cancelled.

The original hosted macOS 15 attempt, [run 51425907692](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/51425907692),
ended with both matrix jobs cancelled before any runner was assigned or any
step executed. Its original aggregate log records `RUST_RESULT: abandoned`.
This evidence leaves the macOS 15 source gates unexecuted; it establishes no
cause for the unavailable allocation. The current explicit macOS 26 selection
uses the same commands, feature configurations, limits and source custody.
A macOS 26 result qualifies the recorded macOS 26 host and exact source;
the original private and hosted macOS 15 observations retain their scope.

## Commands and source binding

The workflow checks out the exact pushed or pull-request head. Both feature
configurations run in independent jobs with Rust 1.95.0 and cargo-nextest
0.9.137, one Cargo build job, incremental compilation disabled, the default
build contract and the reference pending view.

Each job runs formatting, locked all-target checking, strict Clippy and the
complete original nextest command:

```text
cargo nextest run --locked --all-targets --all-features --test-threads 1 --retries 0 --no-fail-fast
cargo nextest run --locked --all-targets --no-default-features --test-threads 1 --retries 0 --no-fail-fast
```

Each nextest step retains the private invocation's 60-minute limit. The
independent hosted job uses the existing Runtime CI's 150-minute job budget.
The all-feature job also performs the original release binaries and examples
build. Both jobs and their evidence uploads must succeed for the aggregate
gate to pass.

Before and after the commands, the workflow checks every tracked ordinary
file against its actual Git blob and executable bit, reads complete bytes
with stable descriptor and pathname identities, and records the full
SHA-256 inventory. Different source inventories or incomplete stage outcomes
cannot produce a passing report. Original logs, both inventories, platform
and toolchain observations are retained for 14 days.

## Scope

This workflow establishes macOS ARM64 Rust source compatibility for the exact
tested Runtime commit. It does not execute the HIA cold compiler pipeline or
replace the retained ARM object consumer, public install/upgrade/recovery
checks, Android device qualification, whole-Worker native qualification or
cross-boot recovery. Its results must be read together with those independent
gates for the same selected release combination. The Linux reference,
pending-v1 and pending-v2 workflows retain their original behavior.

A queued or incomplete run is not a pass. Platform-specific skipped tests
remain visible in the complete original nextest output and are not converted
into executed cases.
