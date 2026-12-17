# Current RuntimeConfig, host-prefix and Worker23 host projection

This private successor adds three HIA pure-data components for the current
Runtime configuration shape: RuntimeConfig has 6 fields, HostConfig has 19
fields, PrivilegedAction has 5 fields, and HiaWorkerProfile has 23 fields. It
preserves the retained historical Worker12 parser and validator as source
inputs. No existing route, installer, file loader or process owner is changed.

The fixed original Rust reference is commit
[e79b6939239952d0a945714ac5de9ecc9b24020f](https://github.com/TrillionniumFoundation/hepta-runtime/tree/e79b6939239952d0a945714ac5de9ecc9b24020f).
In particular, current HostConfig has no `native_jobs` field. Serde ignores
that unknown host field. The separate historical Host20 native-jobs parser
therefore cannot substitute for the current Rust configuration parser.

## Components and scope

| Component | Private protocol | Implemented behavior |
| --- | --- | --- |
| generated-v1/json.hepta | HRCCJ001 | Current typed JSON parsing, defaults, original declaration-order canonical serialization and typed arena production |
| generated-v1/host_prefix.hepta | HRCFHP01 / HRCFHR01 | Original RuntimeConfig validation through the host loop, stopping before Weight, REA and HIA profile validators |
| projection-v1/projection.hepta | HRCFWP01 / HRCFWM01 | Current Worker23 profile plus the exact eight-field policy of its exact configured host-map key |

The projection emits `profile` and `host_policy`. Its host-policy field order
is name, platform, allow_execute, allow_write, allowed_read_path_prefixes,
protected_path_prefixes, allowed_write_path_prefixes, allowed_cwd_prefixes.
The lookup uses the Worker's configured host-map key; an SSH target alias
cannot select a host. Missing or disabled profiles and missing selected hosts
retain their observed null forms. The projection performs no admission.

The host-prefix preserves original ordering: state directory, nonempty hosts,
controller roots, sorted host keys, checkpoint pair/capabilities/path/digest,
operator policy constraints, operator network requirement, host name and SSH
target, remote state directory, macOS detached/network constraints, ordered
path lists, then sorted privileged actions and their ordered patterns.
It stops after this host loop. Its zero result means only that this prefix is
complete. A complete caller still needs Weight, REA and current Worker23
validation, in that order, before treating a configuration as admitted.

A privileged action pattern reaches the retained child-15 regex request.
This package checks the first actual suspension against the original Rust
pattern and its position in validation order. It does not supply a synthetic
successful regex reply, execute a regex child, or qualify the complete regex
predicate. Calling a pending prefix again without a child acknowledgement
is an invalid continuation; it is not a request replay API.

## Observed evidence

All numbers below are observed, not estimates or transferred qualification.

* The exact original Rust types/defaults and entire RuntimeConfig.validate
  method were compiled in a pure-data harness. Ten source blocks are copied
  byte-for-byte, with offsets and hashes in oracle-v1/ORIGINAL_SOURCE.json.
  The first post-host delegate returns a distinctive sentinel. Later profile
  validators are not run. Regex instrumentation records the actual wrapper
  before calling the original pinned regex crate. The harness's eight-field
  projection is an explicit adapter using those original Rust values.
* Original replay: 409 rows, 406 distinct JSON/default-path pairs, 269 typed
  accepts and 140 typed refusals. The original regex crate was called 50 times
  across the 19 regex-bearing accepted cases. Later regex outcomes are
  preserved as original observations; only the first suspension is compared
  by the HIA host-prefix.
* Independent VM: 1,216 calls across those 409 cases. All 269 canonical
  serializations and all 269 projections match original Rust byte-for-byte.
  All 250 completed host-prefix results, including first error text, match.
  The 19 regex cases match the first requested pattern and suspend.
  Typed deserialization error text is not claimed equivalent.
* Independent boundary attempt: 85 calls and 102 checks passed. It covers
  frame/op/length refusals, malformed typed arenas, private old-protocol
  rejection, exact and insufficient capacity, output/workspace growth,
  completed-buffer reuse with nonzero initial bytes, the historical Worker12
  rejection of a current optional field, and missing/wrong regex acknowledgements.
* Native development verification: 1,301 actual guarded calls match the
  complete observed VM output and workspace bytes and scalar result.
  Counts are JSON 708, host-prefix 291, projection 301, historical parser 1.
  Thus 1,300 calls exercise new sources and 1 call is a retained-source control.
  The 1,167 distinct framed inputs are not 1,167 distinct semantic cases.
  Native qualification replays the complete pinned observed VM buffer records;
  it does not run the VM a second time in the native job.

The existing development compiler is the 646,696-byte B3 image with SHA256
6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3.
Its ordinary 1 MiB compiler output/workspace limits are unchanged. All four
pure-data compilation attempts returned successfully; the fourth compiles
only the unchanged historical parser used by the compatibility control.

| New source | Functions | Blocks | Operations | Largest function | Largest block parameters | Image bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| JSON | 46 | 700 | 4623 | 86 blocks | 12 | 317862 |
| Host-prefix | 98 | 1064 | 7472 | 109 blocks | 16 | 556189 |
| Projection | 45 | 408 | 3648 | 109 blocks | 13 | 239300 |

The fixed limits are 128 functions, 1,536 blocks, 8,192 operations,
256 blocks per function and 16 parameters per block. The host-prefix uses
the full parameter allowance for one block. No compiler limit was increased.

The immutable existing continuation observer is 6,809 bytes with SHA256
e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78.
It checks read-only input, sealed executable image, inaccessible boundary
pages and explicit initial buffers. No new machine-code executor is supplied
by this package. A reuse test restores prior bytes into a fresh guarded
allocation; it does not establish reuse of the same physical address.

## Private data interfaces and resource bounds

All integer header fields are little-endian u64.

The JSON frame is HRCCJ001 followed by operation, root type, default-path
byte length, JSON byte length, then default-path UTF-8 bytes and JSON bytes.
Operation 1 serializes and operation 2 returns the retained HRCFGA01 typed
arena. This qualification uses RuntimeConfig root type 100. The generic
parser's other retained root-type codes are not separately qualified here.
Host/projection admission requires a valid RuntimeConfig arena.

The host-prefix and projection frames contain their respective 8-byte magic,
operation/version 1, arena length, and the typed arena. Host-prefix rejects
the old validator's operations 2 and 3. The host response has its private
magic, success/error status, error code, message length and message bytes.
The projection response has its private magic, zero status fields, payload
length and JSON payload.

Projection limits are 262,144 arena bytes and at least 524,288 workspace
bytes. It serializes in two passes and does not partially publish an
insufficient output. The inherited JSON/prefix growing ABI uses HGRWS002
requests. Pending JSON/prefix calls require the caller to preserve the
input bytes until completion or explicit reset; retained state is not an
authentication seal for altered same-length input. Complete native records
contain every initial and final output/workspace byte.

This is a bounded configuration component. It does not prove every possible
Rust JSON allocation, recursion, huge-number or host resource-exhaustion
behavior. The corpus and explicit boundary list define the observed scope.

## Reproduction and provenance

The authors consume only the pinned baseline sources and current Rust
snapshots in this directory. author_runtime.py retains complete baseline
inverse equality and records changed AST functions separately from the
recomputed map of exact retained functions. author_projection.py independently
inverts imported function/call relocation, restoring only its declared
serializer cursor append edit. The corrected provenance assertions produce
exactly the same three HIA source bytes used for every observed pass.

Use Python with -I -B and without -O/-OO. The external Hepta checkout must
match the Git blob identities pinned by the drivers. A source-only rebuild is:

```sh
python3 -I -B author_runtime.py --hepta /path/to/pinned/Hepta --output /fresh/json-host
python3 -I -B author_projection.py --hepta /path/to/pinned/Hepta --generated /fresh/json-host --output /fresh/projection
python3 -I -B verify_original.py
```

The original oracle project includes the exact source, original Runtime
Cargo.lock, and the reachable original-version seed lock. The initial build
that asked Cargo to resolve the yanked serde 1.0.229 version failed and remains
recorded. The successful build starts from the original lock's reachable
version/checksum identities, verifies every resulting registry package against
that lock, then runs a locked offline rebuild. It does not substitute a
different serde version. build_original_v2.py uses the observed
/home/qq/.cargo/bin/cargo +1.95.0 toolchain and preserves all outputs.
receipts/original-selected-Cargo.lock is the resulting 25-package registry
closure. The ambient state-directory environment is supplied explicitly as
a scalar test input; filesystem loader/default-startup behavior is excluded.

qualify-vm-v2.py and qualify_boundaries_v2.py can be rerun with fresh output
directories using this source directory, corpus-v1.json and the original
replay directory. build_native_v1.py consumes this directory and the exact
external B3 image. qualify_native_v2.py consumes the pinned actual VM
reports/archives, successful native build and the existing observer. The
published receipt copies and RAW_EVIDENCE.json identify complete durable
buffer/receipt archives. Preserve original filenames when reconstructing
these input directories; receipt hashes are exact byte identities.

## Retained attempts and unresolved integration

The successful original build/replay jobs are
1a274242f09-10ced-1844d and 1a27425aeab-10ced-18483.
Observed successful VM, boundary, native build and native replay jobs are
1a274362475-10ced-18657, 1a2743b1102-10ced-186ed,
1a2743e94bf-10ced-18759 and 1a27440d59f-10ced-1879d.

Local sessions 9046 and 43066 lost their executor before a terminal result;
they are not passes. Remote launch-unknown identities
1a2743507fc-10ced-18631 and 1a274399bc1-10ced-186cb were fenced against future
original launch and were not replayed. Their historical execution remains
unknown. The successful attempts have different durable IDs and exclusive
output directories. The earlier original-build failure
1a2741a6476-10ced-18315 is also retained.

The first packaging attempt also refused a source-hash mismatch: three local
entry-control copies had one extra terminal newline compared with the exact
already-executed remote drivers. The failed package remains recorded in
PACKING_ATTEMPTS.json. Only those local copies were normalized; 18 fresh
optimized-mode refusal checks then used the exact executed bytes. No HIA,
native image, original result or native/VM observation was changed.

Remaining work includes the actual regex owner binding, Weight/REA/Worker23
validation suffix, current-profile identity/canonical-digest integration,
filesystem snapshot/configuration-loader binding and original caller ordering.
No production qualification, public routing, installation admission, complete
transitive dependency seal or removal of the old implementation is granted
by these component tests.

