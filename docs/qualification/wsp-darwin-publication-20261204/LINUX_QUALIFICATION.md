# Independent Linux owner regression

The exact owner filter used on macOS was run independently on Linux x86_64 with
Rust 1.95.0 and cargo-nextest 0.9.137. All **39 selected tests passed**, with one
test thread, zero retries, and `umask 022`; 2524 unrelated tests were skipped.
The different Mac/Linux test counts reflect platform-gated tests.

## Source and binary identity

This is a combined-source regression. Its starting source was the separate QR
candidate `f8fef63c51564386f16c7b07d9b0eda1829a8b04`. The exact 13 Rust changes
from portability patch
`4e5936bba90c21f929e40282b4ecde2c0ce1e6050f4df477e0882b9c2452dedb`
were applied. An additional 73 original tracked compile-time fixture files were
restored from base `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`.

The complete 623-file manifest has SHA256
`2051e28b020d0886294c6bfc4a4291cedb8484f6c40f212b36b3f6b8b75a0c45`.
`verify_package.py` checks that all 13 Rust candidate digests agree with that
manifest. The actual runner verifies the entire source file set and every listed
digest before and after testing. The test binary is 100,877,512 bytes, with SHA256
`9a5bf043d44c3ec238b5aaa1ab7aa638c9532b4034ddc9dc7050395094bce363`;
it also remained unchanged after nextest.

The noncompiled current REA ledger was deliberately not included in this Linux
overlay. Neither this receipt nor the standalone Mac projection qualifies the
combined QR plus Darwin ledger. That current projection must be regenerated from
the actual merged source. Historical frozen qualification fields must remain
unchanged.

## Actual execution

| Stage | Result | Measured wall time |
| --- | --- | --- |
| Owner test-binary build, v4 | Exit 0 | 441.714459840 s |
| Final nextest driver, v2 | Exit 0; source and binary unchanged | 40.104364498 s |
| Tests within that driver | 39/39 passed | 11.081 s |

The filter includes actual artifact and cohort publication, complete-byte
restoration and forward readback, retained-source and retained-outcome corruption,
same-request replay, cancelled RPC guard/lock lifetime, real SIGKILL with fresh
process recovery, cross-process locking, quotas, private-file rules and checkpoint
sidecar ordering. These use synthetic fixture data. The raw nextest log names
every executed test.

The successful command was `cargo +1.95.0 nextest run --locked
--no-default-features --lib` with the same filter documented in the main README,
`--test-threads 1 --retries 0 --no-fail-fast`. It allowed locked registry
downloads during metadata preparation. It was **not an offline run**. The final
log includes those downloads, followed by a 0.17-second incremental build and the
39 actual tests. No test was rerun to obtain a different outcome.

## Unsuccessful preparation remains recorded

The initial nextest installation failed when the system `/tmp` quota was
exhausted. It was retried in an isolated task temporary directory. Two early
owner builds were cancelled to restore missing tracked fixtures and move
temporary files; their completed elapsed durations are unknown. An offline
owner build failed on a missing `aho-corasick 1.1.5` archive. The first nextest
invocation failed before tests because its all-features metadata query needed
the locked `aead 0.6.1` archive. These are infrastructure/preparation failures,
not passing owner runs and not scientific model experiments.

`evidence/linux/failures.json` records exact jobs, terminal states and measured
durations. The original failed-operation receipts accompany it. Successful
build and nextest receipts are separate. Source preparation, transfer, review,
cancelled work and earlier tool installation are not hidden inside a claim of
11.081 seconds of total development cost.

## Limits

This filtered test result does not claim full repository CI, all features,
all targets, Clippy, physical power-loss behavior, live deployment, a model
pointer switch, neural quality or trading gains. Worker admission/publication
remain Linux-only; the Darwin port covers the named native owners. Linux 7.0.0
with glibc 2.43 and x86_64 is the observed environment. The original exported
runner is evidence of this exact isolated execution, not a generic deployment
script.

Evidence export replaces the exact Linux home prefix and host name with
placeholders. `EVIDENCE_INDEX.json` binds original-capture and exported hashes.
The relative-path 623-file source manifest is unchanged byte for byte.
