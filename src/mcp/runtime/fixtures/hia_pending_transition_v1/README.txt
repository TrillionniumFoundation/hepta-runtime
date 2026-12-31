# Original pending policy oracle

These complete inputs and outputs come from the unchanged production
`PendingView` decision and checked-count bodies at Runtime
`17ad19473e54624f2acde224a7e4fed66b24b0b6`. `ORACLE.json` records the original
Rust 1.95.0 execution; `PREPARED.json` binds the extracted bodies and fixture
adapter. The 432 records are deterministic synthetic records with no user
parameters or output.

The linked consumer test compares every complete 64-byte response to this
original oracle. Separate existing redb tests exercise the actual `PendingView`
consumer, original archive validation, read-only cohort and final snapshot
fences. These fixtures do not emulate that database, its lock or those fences.

Pre-HAR1 JSON cache records with invalid owner, request-ID or tool strings are
outside the fixed typed HIA wire domain. The consumer selects the unchanged
Rust transition before calling HIA for those records, preserving its exact
equality, identity, terminal and validation order. A native error never falls
back to Rust. This legacy compatibility domain remains a Rust dependency;
the candidate does not claim complete replacement of all record domains.

The image is the 26,455-byte HIA component whose SHA-256 is
`591e523bb889e6f205205af88b6831fb0c261621b194049481b7250b1543c156`.
It is selected only by the explicit `native-pending-v1` Linux x86_64 candidate
build profile. This is not an installed-service receipt, a replacement for the
remaining snapshot effects, or qualification of other platform ABIs.
