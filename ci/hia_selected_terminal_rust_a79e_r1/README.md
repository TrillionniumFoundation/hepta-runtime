# Fixed S4 selected terminal Rust observation

This is an isolated source-candidate observation for Runtime S4
`8b599f30f4438e64eca3b6c861c149d06e60a07d`
(tree `2ce07780a86bfd8b528dd88b048cebacc0d037c5`) and the complete
three-leaf packet `67ad141dc190a4d5ae050df3fcbb0380f77951be`.

The original 32 workflows and their filters remain byte-identical. Only a push
to `audit/hia-runtime-selected-terminal-rust-a79e-r1` selects this new workflow.
The carrier contains the full immutable candidate packet, input, observer and
manifest. It does not overlay the three Rust files on the carrier checkout.
The observer makes a separate ordinary S4 checkout, verifies its raw commit,
ordered parents, complete tracked Git tree, all file bytes and modes, and then
applies precisely the three reviewed bodies.

## Actual commands and source relationship

Rust 1.95.0, cargo-nextest 0.9.137, Ubuntu 24.04, CARGO_INCREMENTAL=0,
CARGO_BUILD_JOBS=1 and umask 022 preserve the original ci.yml selection.
The job retains its original 150-minute limit. No release/installation deadline
is borrowed or enlarged. Each command has complete request, stdout, stderr,
return, timeout and original-process-group observations; this is not a Worker
terminal receipt or a general descendant-reaping claim.

The observer runs actual cargo +1.95.0 fmt --all in the private source. It retains
every complete before/after Rust body changed by the formatter, the literal
format-only diff, and the complete resulting source tree. Only .rs formatting
changes are allowed in this phase. It then requires cargo fmt --all -- --check.
All subsequent compilation and tests bind that exact formatted tree, whose
full physical source and Git/tool observations must remain unchanged.

Both --all-features and --no-default-features run original locked all-target
cargo check and strict Clippy (-D warnings). Both then run the full natural tests
under these explicit module prefixes:

- `mcp::hia_provider::`
- `native::`
- `mcp::hia_worker_release::tests::`
- `mcp::runtime::hia_release_owner::`
- `mcp::runtime::hia_release_ledger::tests::`
- `mcp::runtime::hia_release_terminal_profile::tests::`
- `mcp::runtime::jobs::observe_request_tests::`
- `mcp::runtime::jobs::terminal_publication_tests::`
- `mcp::runtime::jobs::output_durability_tests::`

The unchanged native observer and original owner/ledger/terminal modules are
included with the complete provider modules. Each actual nextest discovery is
retained in full, every one of the 15 new methods must be found and runnable,
and each selected test name/count must match the final JUnit report. Original
ignored tests are recorded as ignored, never promoted to passes. CLI options
remain --test-threads 1 --retries 0 --no-fail-fast. The external nextest config
adds only JUnit location and complete output capture to the default profile;
no timeout, retry, group or eligibility override is added.

This finite source observation does not run the complete original CI, native
pending v1/v2 qualification, release build/packaging, live installed Worker,
Core proof or service installation. Those requirements remain separate.
The S4 source-registration seed is not declared to be a released Runtime.

## Evidence and publication

Before/after source rows include every tracked path, mode, byte count, SHA256
and actual Git blob. The full raw base commit is retained. The original Git
directory, all carrier input files and selected actual tools are captured
before and after. System tools may legitimately have multiple links; their
actual native metadata and full bytes are observed and must remain identical.
The single-link rule remains in force for private source and carrier files.

All command streams, test discovery, JUnit, full formatter bodies and full
publication before/after bodies are retained in the artifact. ORIGINALS.zip
is fully reread with every CRC, member SHA and closed member set checked.
REPORT.json precedes archive verification; TERMINAL.json records the final
overall status and any archive/deadline failure. Partial evidence is uploaded
on failure. No output digest is hand-edited, no source is committed in CI and
no ref is written. A source before/after artifact is a reviewable candidate,
not publication permission or a passing product release.
