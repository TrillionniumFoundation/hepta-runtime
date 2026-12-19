# Current launch closure and retained retirement compatibility

## Problem and change

At `535e303af8bb2cfcfab84a37d7c3cfdcdc5ab066`, the original
[Runtime CI job](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50497754003/job/155814062694)
ran 2,964 tests: 2,960 passed and all four failures were in `retirement_tests`.
The actual nine-member compiled closure was
`637746b57959d58eb1a1b83bb0bf138a3a03707e9d560a49aef27c95aa4d581b`,
while the qualified closure pin still named
`b4101151e5e7a6ddba79cfd8e87746d79cc47c010a0c3b28e06edb46b4adb63e`.
The compiled-source guard correctly refused the mismatch. Formatting and the
two feature configurations of check and Clippy passed in that CI run; later
release and control-plane steps did not run after the test failure.

The original Worker launch passed 131,972 source bytes as one argument,
exceeding the 131,072-byte bound including its terminating NUL. The launcher
now keeps short source arguments unchanged and losslessly compresses larger
trusted source arguments within the same bound. Both launch backends use the
bounded argument. The original runner archive remains unchanged.

Five additional controls passed with zero skips. They cover ASCII and UTF-8
limits, incompressible-source refusal, real isolated Python arguments and
binary-stream semantics, and the complete current Worker source roundtrip.
The complete source is preserved byte-for-byte; its transported argument
including NUL is 71,867 bytes. The complete-source child executes its normal
prefix and stops at its original argument guard before workload submission.
Original outputs are retained in inline-controls.json and inline-controls.log.
The sibling Rust test runs those controls with the compiled source bundle.

The current change qualifies the complete source closure after bounded inline
runner transport is applied. It preserves the existing current-source guard.
Only the known prior v2 qualification tuple can be read from an existing
immutable fence and re-synchronized under the same original job identity.
New management requests require the current tuple. The controller accepts an
old v2 acknowledgement only when `reused_retirement` is true and all original
identity and publication checks pass. Neither old nor current results supply
historical execution success, process quiescence, or permission to replay.

The prior v2 helper is retained byte-for-byte as a test input under
`src/mcp/runtime/fixtures/launch_retirement_qualified_v2.py`. Its SHA-256 is
`60d550719a3ce830b2e9503cb70971dbd9b51d2ff62bab7a2209b6638846aaef`.
The recovered original archive remains unchanged, with SHA-256
`65bfc0b02f7cdd9d0ca7774d3c474566132179b14713f64e7b72742b678a41f5`.

## Observed source qualification

The original Python filesystem controls ran with the current source strings
and the unchanged original archive. The four observed suites were:

| Suite | Methods | Failures | Errors | Skips |
| --- | ---: | ---: | ---: | ---: |
| Recovered original v1 baseline | 27 | 0 | 0 | 0 |
| Current v1 helper with exact legacy start | 27 | 0 | 0 | 0 |
| Current v2 helper with exact legacy start | 27 | 0 | 0 | 0 |
| Current compiled launcher and retained v2 compatibility | 10 | 0 | 0 | 0 |

All 91 methods passed. The new controls verify old v2 read and re-sync preserve
the original fence bytes, inode and qualification tuple, and that new requests
cannot select that prior tuple or mix its members with the current tuple.
Original race, interrupted-publication, filesystem identity, v1 compatibility,
and no-fence positive controls remain present. Every fixture backend refuses
dispatch; actual provider or workload dispatches were zero.

The qualified start SHA-256 is
`e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167`.
The qualified nine-member closure SHA-256 is
`b0687ba1388094a5e90977dd5d189d7ce7f4acd765da25aa3effb8358f15b79c`.
`source_identity.json` records each member and the surrounding source-file
digests as observed during this run. `controls.json` and `controls.log` are the
original returned output. `result.json` records the exit status and output
digests. No expected hash was changed during the control execution.

## Scope and remaining gates

This is a qualification of the recorded source closure and its Python
filesystem behavior. It does not establish the final Rust binary identity,
installed-service identity, an ARM run, or release readiness. The existing
Rust test wrapper includes these controls and the new historical v2 fixture;
the original locked format, dual-feature check/Clippy/nextest and release gates
remain required on the published commit. Later formatting of surrounding Rust
does not change the embedded closure, but whole-file hashes in this record
continue to identify this observed source snapshot only.
