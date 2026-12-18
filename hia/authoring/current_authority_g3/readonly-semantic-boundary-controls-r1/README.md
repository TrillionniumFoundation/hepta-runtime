# Actual refusal layers for the offline semantic boundary

The original 14,120-byte collector and eager Capsule implementation remain an exact prefix.
The new private view admits the fixed external SOURCE digest and its complete metadata first.
A trusted, independently source-bound and preloaded pure semantic callback reads the actual
copied data. Before returning any success, the unchanged eager Capsule verifies every artifact,
and every byte and inode read by the callback is rechecked.

The callback must not import, compile, or execute code obtained through the unverified data
view. Its code is captured and admitted before the read-only guard. This helper does not create
a sandbox, qualify callback semantics, grant execution authority, or replace that guard.

Original callback exceptions are propagated unchanged. Observations distinguish fixed-metadata,
semantic-reader, complete-capsule, and final input-readback refusals. A test actually changes an
output tail and rebinds CAPTURE, reaches the supplied semantic tail check, and observes its
original exception. Another test deliberately ignores the difference and proves the mandatory
complete final admission still refuses it. Late same-byte inode replacements, unread artifact
changes, closed/cross-thread reads, foreign paths, and vacuous callbacks are also refused.

All 24 original data controls plus 14 new boundary fixtures passed with strict TestResult:
38 tests, zero failures/errors/skips/expected failures/unexpected successes. This is source/data
qualification only: the original 16 mutation suite, relocated 11-probe guards, full offline
semantic reader, and actual native/Rust qualification have not been run by these controls.
