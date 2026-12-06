# Private pool Profile capability

This component implements the original `Profile::load`, `verify_files`,
`verify_files_checked`, and `verify_boundaries` methods. The policy runs in HIA;
the freestanding carrier performs closed filesystem, configuration-query,
memory, and clock actions. Its four C translation units are compiled with the
fixed compiler and commands recorded by the normal image build. The resulting
assembly is reproduced byte for byte, composed with the original assembly
units, and admitted through the original single `.text` linker and packer.

## Private capabilities

The image tuple contains ten pointers in this order:

| Index | Image |
| --- | --- |
| 0 | Profile capability |
| 1 | Complete typed Specification parser |
| 2 | Pinned file |
| 3 | Fixed system program resolution |
| 4 | Private directory and socket stamp |
| 5 | All installed host projections |
| 6 | Existing Profile policy |
| 7 | Streaming SHA-256 |
| 8 | Original errno text |
| 9 | Shared statx metadata policy |

The query capability is 32 bytes: actual installed engine pointer, serial-owner
context pointer, `uint64_t enter(void *)`, and `uint64_t leave(void *)`.
The installed owner must coordinate every user of that same engine. After a
successful enter, the original slot-11 operation and its complete borrowed
output copy take place in one synchronous segment, followed by exactly one
leave on every outcome. Failed enter cannot retain a lease. A Profile-local
mutex does not establish this obligation for other consumers.

The original operations are 3 (complete runtime policy digest) and 16 (complete
typed host arena). The original `runtime_grow_owned` allocation/child mechanism,
full return register, descriptor checks and fixed slot 11 remain in use. The
request is the original 24-byte `HRCFGQ01` header with zero payload. A successful
operation 3 returns 64 bytes; operation 16 returns its complete extent. No
configuration snapshot or caller-supplied digest substitutes for these calls.

The environment pointer is the actual initial process `envp`, retained for the
capability lifetime. Each relevant original check observes `SSH_AUTH_SOCK`
through it. The shared statx anchor is the single process capability; no leaf
initializes or duplicates it. All these capabilities outlive the Profile and
every in-flight verifier.

## C interface

The authoritative declarations are in
`pool_profile_capability_native_bridge.h`. All status values use the full
64-bit return register.

`runtime_pool_profile_create_native(images, query, initial_envp, anchor,
path, path_bytes, &profile, &result)` returns zero only with a complete owned
`HPOPCP01` response. An ordinary policy or I/O refusal is response status 1 and
leaves `profile` null. Resource/ABI refusal leaves both output slots empty.
Callers initialize those slots to zero.

`runtime_pool_profile_verify_native(profile, mode, deadline_low,
deadline_high, stop, &result)` preserves the original three methods. Mode 1 is
`verify_files` and requires deadline zero. Modes 2 and 3 use the same absolute
128-bit monotonic deadline and borrowed atomic-u64 cancellation flag at each
original check point. Mode 2 performs full file checks; mode 3 performs boundary
checks. No new deadline is derived during the call. Each verifier owns an
independent workspace, including the captured file, parent and policy records.

`runtime_pool_profile_view_native(profile, &borrowed, &bytes)` lends the
immutable completed load view. `runtime_pool_profile_result_free_native`
releases an owned result. `runtime_pool_profile_free_native` requires all
verifiers and borrowed views to have ended. It releases no borrowed engine,
environment, serial owner, or metadata anchor.

## Result and view

The 112-byte mechanical result contains pointer and length at 0/8, actual
effect/file-read/byte-read/SHA/current-check counters at 16/24/32/40/48, live
handles at 56, guarded mapping fields at 64, self binding at 96, and magic at
104. The complete header definition is `pool_profile_native_support.h`.

`HPOPCP01` begins with a 256-byte header. Its u64 fields are status at 8,
diagnostic length at 16, host count at 24, four path lengths at 32/40/48/56,
SSH device/inode at 64/72, 32-byte policy digest at 80, 80-byte parent stamp at
112, and encoded host bytes at 192. Bytes 200 through 255 are zero. Successful
payloads contain config, known-hosts, agent-socket and socket-parent path bytes,
then sorted `(name length, target length, name, target)` host records. Error
payloads contain only the complete original diagnostic, with all unrelated
fields zero. A successful verification response contains the zeroed remaining
header and no load payload.

## Qualified scope and evidence

The final behavior run is
`/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-behavior-v6`.
Its report is 29,615,206 bytes, SHA-256
`dd2daa49631aa4490c08c6943001280ae90b601d49a92a0cf53d1fcf070bdd89`.
Durable job `1a24962eb81-e37d-128e4` completed successfully with exit 0:
159 cases, 422 complete original Rust comparisons, 10 actual installed-engine
query comparisons, and 95.927 seconds. The original Fixture exchange/cleanup
limits remain 60/30 seconds. Its complete fixed source is compared with the
predecessor before extracting the original class; the only class adaptation is
the explicit process environment. All 53,959 source and evidence files were
bound and reread at the end by the gate.

The complete original Rust Profile methods execute with the fixed Rust 1.95
toolchain and actual dependency closure. The original-report SHA is
`90da931ac119c8b4144036f23aadd70cd0276dba45a62e389472d1ea7bbebe5d`.
The complete installed fixture report SHA is
`851761cd490468c9a5d7b1b1a5eb3b26c614990a04d92fa228eb19422d05ca3d`.
That fixture retains all original 148 physical image bytes, adds the ten
Profile images, and explicitly points its seventeen configuration members to
the current normally compiled tuple. The old configuration behavior is not a
claim of this run. The actual fixture ELF is 58,007,552 bytes, SHA-256
`46ce39b631e0e7d8888336994c723d6fb56446be055f815adac96506826ede3f`.

The engine in this gate is owned by one synchronous fixture thread. Actual
coordination with every public config consumer remains an integration
obligation. Agent lookup, PrivateRoot/Core lifecycle, workers/masters/queue,
public pool routes, the complete Runtime workflow, and cloud CI are outside
this component result. The test-only observed entrypoints are not an additional
claim of this production gate.

## Source replay

The frozen export maps every source to its actual executed origin and full
byte identity. The normal builders retain their complete cold admission,
compiler and dependency checks. The image builder accepts an explicit source
bundle; the complete fixture builder requires the fixed original full graph
and admits fresh complete Profile/current-config construction reports. The
behavior qualifier deliberately fixes its predecessor report SHAs. To qualify
a newly constructed predecessor or a new repository layout, create a new
explicit qualification version and retain the same cases, assertions and
limits. Copying this source package does not retroactively qualify that new
layout. The separate Specification, file/resolution and directory gates remain
identified by their own executed sources and reports.
