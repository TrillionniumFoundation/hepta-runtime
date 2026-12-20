# Runtime recovery-chain candidate — 2026-12-19

Base: `818d86257d05f859e81ceff25f2f86e8f78e9d4c`.

## Changes

- Read one original terminal page again, at identical offsets, only after a typed transient I/O transport interruption. One retry per page; no workload replay. Inspect nested `io::Error::get_ref()` so an inner timeout, authorization refusal, or other non-transient I/O error cannot enable a retry. Retain final publication and byte-integrity checks and count actual attempts.
- Retain the exact installed eleven-tool catalog `61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8` for observation of an existing owner. This does not admit a new owner or grant newer source/slot capabilities.
- Bound each private helper output while reading, with simultaneous stdin/stdout/stderr movement and original process-group cleanup inside the existing operation deadline. Preserve historical retirement fence tuples for read/reuse only and bind new requests to the updated source closure.
- Refresh only the two changed REA source-manifest records. The frozen inventory, historical environment and qualification fields are unchanged: 0 qualified, 229 open; raw reference authenticity was not reverified.

## Validation recorded before publication

- Original source-pair controls: 251 tests across six suites passed for the parent source-pair repair.
- Private helper transport controls: 14 tests passed, 9.812 seconds, no failures or skips.
- Original inline argument controls: 5 passed.
- Updated REA source projection: check-mapping passed; original 29 regression tests passed, 2.066 seconds. Two initial sparse-checkout attempts lacked required repository modules; those attempts were failures, and the missing exact-source modules were supplied before this successful run.
- The first combined Rust candidate was formatted by Rust 1.95.0 on the configured desktop. Its test process became unobservable when the authenticated host access path timed out; its terminal result is unknown.
- A separate Rust 1.95.0 probe confirmed that `io::Error::source()` can skip a nested `PermissionDenied` while `get_ref()` preserves it. The two page files were then revised. This revision has not yet passed Rustfmt or the actual Rust test suites; the unchanged original branch CI must decide those results.
- Historical retirement CLI controls timed out locally at their original 90-second limit before the current candidate controls. Those failed attempts remain evidence, not passes.

## Qualification state

This is an isolated engineering candidate. Main qualification, ordinary installed reads through the new runtime, complete source producer use, sealed native Worker execution, recovery, and same-source ARM execution remain open. No production installation was replaced and no original test, sample, timeout, security policy, or historical evidence was relaxed to obtain a pass.
