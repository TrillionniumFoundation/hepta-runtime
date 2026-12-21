# Unobserved-launch retirement compatibility

This change restores the deployed `process_retire_unobserved` API while retaining
current launch, Worker, cancellation, and observation code. Existing v1 and
profile-v2 fences keep their original bytes. New management requests name the
current compiled-closure profile v3; its wire fence/result schemas remain v2.
All profiles keep historical execution and business effects unknown. The current
source requires its own execution gates before any release qualification.

## Exact recovered source

The original deployment operation was `pft-launch-retirement-20261202-f581-v3`,
based on commit `09464736e815940ee4c5bf91d36f6c84a3faee2c`. Its release manifest
has SHA256 `bf6cfcc683f242345a09d3db0637fa064a4c7786e449ba582457273b04170a2c`.
The original binary has SHA256
`ab55d57ae179ef06badb39e1c4e0f51474b54311e8805787e8823ed5c05d0741`.

Original ordinary owner `1a236979256-50d7-3218`, request digest
`644a4620b866868da2cfd4296ea1fc086fd99f375033375f50787d6b6480b909`, retained
358487 stdin bytes, SHA256
`7181400ec8b59657a6725f116474be1b1fd6cc2076019ab440e6a120c31c9520`.
Its original source archive has SHA256
`0243f056a48eebd4ae7b035c230b5eb020bb69b1e64939bea8822209faec3f65`.
Formatting those exact pre-format Rust inputs with Rustfmt 1.95.0 reproduced all
four deployed source hashes; the Python source required no formatting:

| Deployed file | Bytes | SHA256 |
| --- | ---: | --- |
| `src/mcp/runtime/jobs.rs` | 192829 | `5c985d6ee680f128c0d3fcca738bb0c3d60999e2c64bd28e6156ad43de3db57d` |
| `src/mcp/server.rs` | 181464 | `3edd14f3a8edf06d67510524468ba518258f7005b8c1a252766c4113ac964c25` |
| `src/mcp/runtime/jobs_retirement_tests.rs` | 6122 | `db1e7349d5dd5577f6f1977131b795c2f9a3b3193620bc6fe8f913cdb22f4e3e` |
| `src/mcp/runtime/launch_retirement.py` | 15970 | `eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef` |

The preceding release manifest has SHA256
`f099de76131bb4b5fd52ebf1f15fc4a1916f5ba5db2bb9675e0d4442dca27b65`.
Original owner `1a2367e295f-50d7-3105`, request digest
`504d28807a1e4d4689db83e9059ef503f73e36e2b0aadc00934400fd36ef9b80`, retained
the preceding 185347-byte `jobs.rs`, whose SHA256 is
`be63d9bb9aabd49229ec36cf1b97fa302369322edb85128ff750145f90e89440`.
Removing only the retirement registration and method from the deployed server
reproduced the preceding 180531-byte server, SHA256
`dc447459152be1c95b2355954a14880880da8808da9c4bfa67c6eb0697093147`.
The original retirement delta is exactly the four files above; `src/native.rs`
was unchanged by that delta.

The test fixture `fixtures/launch_retirement_build2_inputs.tar.xz` is the exact
110416-byte original input archive, SHA256
`65bfc0b02f7cdd9d0ca7774d3c474566132179b14713f64e7b72742b678a41f5`.
Its original base64 stdin has SHA256
`2cb24211723c317bb4711dcd0e79aaade40349c3245014565e6a2b718fbaa59b`.
The test driver checks the whole archive, extracts only four explicitly named
test inputs, and never executes its historical build or deployment scripts.
The 27-method original control file is unchanged inside it, with SHA256
`a6c9355669db6d55ab8678bdb4f96f37d445f1b83709815504a98f906c6167fd`.

The original release records 45 Rust tests: four retirement tests and 41 existing
tests. Recovered manifests and inputs do not constitute a new Rust execution.

## Version and identity rules

| Property | Existing v1 fence | Retained profile v2 | New profile v3 |
| --- | --- | --- | --- |
| Fence schema | `hepta.remote-launch-retirement.v1` | `hepta.remote-launch-retirement.v2` | `hepta.remote-launch-retirement.v2` |
| Result schema | `hepta.process-retire-unobserved-result.v1` | `hepta.process-retire-unobserved-result.v2` | `hepta.process-retire-unobserved-result.v2` |
| Original helper field | `old_start_helper_sha256`, original `b4a01e3…` | Absent | Absent |
| Qualification fields | No new fields | One of the two complete retained v2 tuples below | Exact current v3 tuple |
| Management reconciliation | Same bytes and inode | Same bytes and inode | Same bytes and inode |
| New registered management publication | Refused | Refused | Current v3 only |
| Historical job producer | Never inferred | Never inferred | Never inferred |

The v2 profile `hepta.launch-retirement-qualified-helpers.v2` describes the exact
launch consumers against which the fence refusal contract was checked. It does
not identify which helper created an uncertain historical job. No helper field
is retroactively inserted into `JobRecord`, and a v1 fence is never rewritten as
v2. The current entry submits only a profile-v3 management query. Returned v1
and retained profile-v2 ACKs must have `reused_retirement: true`; a fresh ACK
with either historical identity is a protocol mismatch. Retained profile-v2
management input is refused before creating the job namespace. A current v3
query can re-observe and fsync an existing exact v2 fence without rewriting it.

Each version has a separate closed Rust ACK decoder and a closed Python fence
key set. Mixed, missing, extra, or ill-typed fields remain unknown. Original
request/unit/directory binding, canonical ASCII bytes, the 8192-byte cap,
filesystem identities, receipt extent, timestamp rules, and limited historical
claims remain unchanged. Rust returns the validated original remote value.

Status/read still report `authority_scope: current_fence_only`, unknown history,
no historical output, and no durable management-publication claim. A read does
not perform management fsync barriers. Nonzero historical log cursors refuse.

## Original retained profile-v2 compiled closure

The exact old START is 43190 bytes, SHA256
`b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec`.
The START retained by profile v2 is 52220 bytes, SHA256
`56faef6410ed49b4a9b96af6ef7617b17627c0f1f7cd1929bce72dfd8706e40e`.
These historical fingerprints retain their original meaning. Current source
admission is separate; its new transport is described below.

The complete retained profile-v2 closure digest is
`b4101151e5e7a6ddba79cfd8e87746d79cc47c010a0c3b28e06edb46b4adb63e`.
Framing: UTF-8 `hepta.launch-retirement-compiled-closure.v2`, one NUL, then each
key and source in the following key order, with each UTF-8 byte string preceded
by its unsigned 64-bit big-endian length. Missing, unknown, non-string, or changed
members refuse management before remote submission.

| Key | Compiled source | Bytes | SHA256 |
| --- | --- | ---: | --- |
| `capture` | `hia_release_ledger_transport.py` | 7782 | `8a2f5416d235230f5ee3f08c8b32e51d2b899b6483ec0485b291c08b895d630c` |
| `custody` | `hia_worker_terminal_custody.py` | 33004 | `02c9924c3bf0f427d510a5347c7db7d0639e471f094b8f60397bd03a1e157f28` |
| `directory` | `PRIVATE_DIRECTORY_CODE` | 4671 | `0444e9700e0bb9e44b8cd1e1b904e27a78c6b1f7008924e4080b99ebc7e81964` |
| `native` | `hia_worker_terminal_native.py` | 12230 | `508deba20b9900ce1a1fa562a3317761950baf33dc1967dcc1ba7090e4000b99` |
| `protocol` | `hia/authoring/worker_terminal_failure_v1/protocol.py` | 18478 | `20f18fe40a498df63e2581f737c7bbc37055d67c60bbbcc78bd8c4f2569db251` |
| `start` | `START_CODE` | 52220 | `56faef6410ed49b4a9b96af6ef7617b17627c0f1f7cd1929bce72dfd8706e40e` |
| `terminal` | `hia_release_terminal.py` | 21607 | `8c4ac37d7b18b53d1b84fb5dc9ec9b444e2bb4919c3ef858267f269b144acd78` |
| `worker_entry` | `hia_worker_entry.py` | 26939 | `0d05d6ab8c6b78512e0de7105a48d82fd34fc147342e5e30e309b01564deef0a` |
| `worker_terminal` | `hia_worker_terminal.py` | 17537 | `a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444` |

The retained terminal setup before the lock imports the frozen modules and creates
definitions; the keeper starts after the request/fence check. The exact closure
is also executed under an observation hook that refuses subprocess/fork/exec,
socket creation, or workload-file writes before the expected fence refusal.
Opening and wrapping the original launch lock is permitted only for its actual
inode. This qualifies these bytes, not future edits to a closure member.

## Additional retained main profile-v2 tuple

The fixed main source `818d86257d05f859e81ceff25f2f86e8f78e9d4c`
published a second exact tuple under the same profile-v2 name. Its complete
START is 52923 bytes, SHA256
`e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167`;
its nine-member closure is
`b0687ba1388094a5e90977dd5d189d7ce7f4acd765da25aa3effb8358f15b79c`.
It uses the 31498-byte Worker entry listed in the current table below. All
other non-START members equal the current closure. These two component hashes
are accepted together only for an already existing fence. Neither component
may be mixed with the earlier profile-v2 tuple or the current profile-v3 tuple.

The active START remains the complete staged-source loader below. No compressed
inline fallback is added to production. The main branch's original five inline
argument controls remain in the test tree and consume its exact 52923-byte
START fixture plus the eight unchanged closure members. That Rust harness
checks the full retained closure digest before running the unchanged Python
controls. This is test-only coverage of the retained source; it does not claim
that source is the active launcher.

The exact main retirement helper is also a pinned test-only fixture. It creates
a new temporary fence for compatibility tests, while the current helper
observes and re-syncs those original bytes and inode. This does not identify
the producer of any historical job. Archived main qualification documents keep
their original source hashes and results, without transfer to this integration.

## Current profile-v3 source admission

At immutable Runtime commit
`535e303af8bb2cfcfab84a37d7c3cfdcdc5ab066`, the Worker entry gained a
read-only failed-constructor diagnostic, but the declared retirement closure
still named profile v2. Replacing only that entry with its original 26939 bytes
reconstructs the exact retained `b4101151…` digest. The actual nine-component
535 closure is `637746b57959d58eb1a1b83bb0bf138a3a03707e9d560a49aef27c95aa4d581b`;
it is not accepted as the historical v2 qualification.

The new `hepta.launch-retirement-qualified-helpers.v3` profile binds all nine
current components, retaining the same length-framed closure algorithm. Seven
members in the retained table above remain byte-identical. The changed members
are:

| Key | Bytes | SHA256 |
| --- | ---: | --- |
| `start` | 56319 | `bccc25224b52ab236cea3d6a888f1bb378412471a0feac601cfe041fe8ce17fc` |
| `worker_entry` | 31498 | `332a77e0bd53e81b1095971c0f90d29a47b8b069cf35223a67fc48c420b9baea` |

The complete profile-v3 digest is
`aaa04ab05932a22e1a18bbbe18dbdb6180f9b1ecae2ff01aa2f5dcdf7ef014c1`.
No historical pin or archived receipt is rewritten to this value. The original
four retirement CI failures remain records of source that did not match its
declared closure.

Current START retains the exact request/fence and exclusive-lock ordering. It
stages the complete original supervisor source, including both optional Worker
prefixes, in the existing exclusive `runner.py` file. Only a bounded loader is
passed as the Python `-c` argument. Before compilation, that loader checks the
original private directory identity, source inode/mode/link count/extent/stamp,
the complete source SHA-256, and the current named source entry. It closes its
temporary descriptor pins; the unchanged supervisor then repeats the original
request and directory admission. The source cap is one MiB and the loader
argument is less than 16 KiB. Source contents are not truncated.

The backend marker, request binding, isolated interpreter flags, unit properties,
fallback eligibility, resource limits and single dispatch remain unchanged.
No retry, broader execution authority, changed lease state, new service manager
or new production dependency is introduced. The current pre-fence effect
control and the original Worker integration gate remain required. The loader's
eight inert-fixture controls alone do not qualify an actual Worker execution.

## Ordering and failure behavior

The controller rechecks the original durable receipt before and after its
same-key start lane. The retained audit intent and SSH owner preserve that lane
across caller cancellation. Retirement never rewrites the original receipt.
The remote helper retains descriptor-pinned directory traversal, the actual
`launch.lock` inode, exclusive management flock, refusal of original workload
artifacts, and exclusive no-follow fence creation. File, job-directory, and
parent-entry fsync plus post-sync identity/byte checks remain mandatory.

The current and original legacy START implementations acquire the same lock and reject an existing
`launch.json` in a missing-request namespace before stdin, request, runner, or
backend dispatch. If START wins first, its original artifacts instead refuse
retirement. A partial crash file can refuse START while still failing every
positive-publication check. Lost, malformed, or unsynchronized acknowledgements
keep history unknown and automatic retry disabled.

## Regression and release gates

The sibling Rust tests retain the original four authorization/ACK/schema control
groups, add profile and full-closure negative controls, and invoke the Python
driver with actual Rust-generated management, observation, and START scripts.
The driver runs the unchanged original 27 controls through their original CLI,
all 27 unchanged methods against the legacy query and current wire-v2 query using
the exact old START, then all eight current-START controls plus the two main
previous-v2 compatibility controls. Two three-method retained-profile suites
check same-inode observation/re-sync, refusal of new historical-profile
publication, and mixed-tuple refusal, including cross-v2 component mixing.
The earlier tuple uses an explicitly synthetic schema fixture. The main tuple
uses its exact retained helper to create only a fresh private test fixture.
Neither suite claims historical execution. These controls cover old-fence
recovery, new profile identity, both lock winners, both active/legacy START consumers, incomplete
publication, unknown qualification, the pre-lock closure, and a no-fence control
that actually reaches the refusing backend shim.

Candidate adapters bind the helper global as well as the convenience methods:
two original race controls call that global directly. The original test
assertions, subprocess timeouts, and barrier deadlines are unchanged. Tests use
temporary owners, actual subprocesses/flock/fsync/crash artifacts, and shims
that refuse all backend dispatch. No workload, provider, model, activation, or
service change is performed.

The focused Rust 1.95.0 dev-host run must retain the original filters:

```sh
cargo +1.95.0 nextest run --locked --all-targets --all-features \
  --test-threads 1 --retries 0 --no-fail-fast \
  -E 'test(mcp::runtime::jobs::retirement_tests) | test(mcp::runtime::jobs::cancel_io_tests) | test(mcp::runtime::jobs::start_io_tests) | test(mcp::runtime::jobs::private_directory_tests) | test(mcp::runtime::jobs::tests::observation_audit) | test(mcp::runtime::jobs::tests::legacy_audit_failure_cannot_hide) | test(mcp::runtime::jobs::tests::nonobject_observations) | test(mcp::runtime::jobs::tests::audit_publication_)'
```

Then run all current default and no-default check/clippy/nextest and release
gates from `AGENTS.md` and `.agents/release.md`, without retries or changed
budgets. A standalone source-derived Python run and Rustfmt parsing are
development evidence; they do not replace the Rust wrapper test, shipped-binary
MCP qualification, or the original release gate.
