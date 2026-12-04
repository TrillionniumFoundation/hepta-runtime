# Native host observation components

This component is a reusable foundation for the hardware, network and service
collectors. It does not register or claim completion of any public Host tool.
The complete original inspection source remains unchanged.

## Construction

Run the normal source author and native build:

~~~sh
python3 -I -B authoring/host_observation/build_native.py \
  --runtime /absolute/runtime-source \
  --hepta /absolute/original-d3-hepta-source \
  --build /absolute/native-build-cache \
  --output /absolute/new-output
~~~

The original compiler checkout is d3e2c90173cf733e42b299d0c4274df4b593a12f.
The original three-generation bootstrap and its budgets remain mandatory.
The build regenerates and compares every complete HIA and mechanical source,
compiles eleven actual HIA modules with the existing batch-plan.v1 profile,
and assembles four relocation-free mechanical boundaries. It records the
complete input tree before and after, including bytes, mode, inode and mtime.
It writes only outside the runtime source tree.

The component manifest contains source/image identities, loader manifests,
mechanical flat images and export offsets. The supplied root entry must also
come from a source-bound, admitted native HIA image. The four old filesystem
children remain the complete local_canonical, binary_codec, jobs_audit_namespace
and directory_errno programs.

## Fixed child boundary

The exported API is:

| Function | Arguments | Result |
| --- | --- | --- |
| host_observation_bundle_create | pointer to 128-byte descriptor, 128 | owned context, or negative errno |
| host_observation_bundle_invoke | context, complete request pointer, extent | HIA return code |
| host_observation_bundle_output | context | borrowed result pointer, or null |
| host_observation_bundle_release | context | 0, or negative errno |
| host_observation_bundle_destroy | context | 0, or negative errno; borrowed result is busy |

The descriptor is HOBLCF01 followed by version 1, eleven image entry pointers,
secure flag 0/1, and two zero words. The entries, in order, are the collector
root, system IO, raw command, UTF-8 text, fields, number lexeme, number value,
canonical, SHA, namespace and errno. The caller owns the admitted RX mappings
throughout the context lifetime.

The HIA root uses the original HJAUA001 128-byte action at workspace offset 256,
with the original monotonically increasing sequence and receipt validation.
Action 37 has exactly five arguments:

| Argument | Meaning |
| --- | --- |
| role | 1 IO; 2 command; 3 text; 4 fields; 5 number lexeme; 6 number value |
| request_offset | complete child request in the parent workspace |
| request_extent | complete request length |
| reply_offset | admitted destination in parent workspace |
| reply_capacity | available destination capacity |

The action result is the complete required response extent. If it exceeds
capacity, the destination remains unchanged and the child result stays held.
After growing the parent workspace, the HIA root sends a new action sequence
with the same role and complete request bytes. The destination offset and
capacity may change. The boundary then copies the retained result and releases
the child. It never repeats the command to satisfy destination growth.

A changed role or changed request while a result is held is a mechanical fault.
Returning a parent terminal while a child result remains held is also a fault.
Aborting the parent releases retained results and destroys both owned effectful
child contexts. The existing descriptor, thread, fork and poisoned-context
checks remain in force. A live output borrow prevents destroy and reentry.

IO and pure responses are copied whole. The command reply is HOBCRP01, a
128-byte header followed by complete stdout and stderr. It is the original
HOBCRS01 result with only three mechanical changes: magic, stdout offset 128,
and stderr offset 128 plus stdout length. Both offsets are frame-relative.
All status, errno, wait status and monotonic timestamp words remain unchanged.

The root returns HOBLRS01: four u64 words containing magic, version 1, payload
length and zero, followed by its complete payload. This is a transport result;
the collector remains responsible for business JSON and diagnostic policy.

## Raw observations

HOBIRQ01 contains eight u64 words: magic, version 1, kind, raw path length, and
four zeros, followed by a path without an embedded NUL. Kinds are complete file
read, follow-stat, complete directory read, realtime clock, uname, lstat, and
getuid. Clock, uname and getuid use an empty path. HOBIRS01 contains magic,
kind, success/error status, errno, raw payload length and three zeros, followed
by the complete raw payload.

The getuid result is the real user ID, not the effective user ID. Stat/lstat
returns the native 144-byte x86-64 structure; uname returns its complete raw
structure. No business decoding, trimming or field selection occurs in assembly.

Directory kind 3 is explicitly a complete-read operation. On a read failure it
does not expose a partial prefix. Python glob can expose a prefix before an
iterator error; a collector must implement that separate streaming behavior
before claiming the full original glob domain.

## Raw commands

HOBCRQ01 is a 128-byte header with magic, version 1, argc, envc, argv-byte
extent, environment-byte extent, stdin mode 0 inherited / 1 supplied, supplied
stdin extent, timeout in nanoseconds, and seven zero words. The payload contains
argv, environment and supplied stdin. Each vector element is a u64 byte length
followed by raw bytes; embedded NUL is rejected.

The complete environment is supplied by the HIA caller. PATH lookup, error
precedence, pipe ownership, nonblocking input/output, timeout, SIGKILL and
wait/reap decisions are HIA policy. The boundary only admits spans, owns raw
descriptors/child handles and executes the selected syscall. The direct child
is reaped before publication. Raw stdout/stderr grow without an invented
8-MiB command cap.

The underlying HOBCRS01 response has sixteen u64 words: magic, version 1,
status (complete / spawn error / timeout / IO error), errno, raw wait status,
stdout workspace offset and length, stderr workspace offset and length, start
and end monotonic nanoseconds, and five zeros. Direct users borrow the original
command workspace until release. The fixed-child boundary uses HOBCRP01 as
described above.

The POSIX timeout sequence preserves the observed original Python behavior:
kill the direct child, wait, then close its streams. This component does not
claim the different privileged-helper tail/drain policy.

## Qualification

The source inventory binds the exact complete reports, including:

| Domain | Observed coverage |
| --- | --- |
| UTF-8 text | 140,172 original-function comparisons and 85 boundary controls |
| Number lexeme | 29,658 comparisons and 86 controls |
| Binary64 value | 86,250 comparisons and 121 controls |
| CPU/memory/supply fields | 6,918 whole original-script comparisons and 86 controls |
| File/stat/directory/clock/uname IO | 40 physical calls and 77 malformed controls |
| lstat/getuid successor | 16 additional physical calls; all retained IO cases |
| IO receipts | 54 complete scenarios, 165 malformed receipts, 370 actual HIA calls |
| Raw command | 74 complete original subprocess comparisons and 146 malformed controls |
| Fixed-child bundle | 200 successes, 30 failure/lifetime calls, 147 descriptor controls |
| Retained filesystem boundary | All 33 original cases in each of five kernel profiles |

The fixed-child tests use a clearly identified qualification-only HIA parent.
All six children are actual normally compiled HIA programs. Complete input,
output and workspace buffers are retained. Command side-effect markers prove
one execution across repeated output growth. Tests cover destination movement,
request mutation, abandoned results, child refusals, descriptor controls,
poisoned reuse and FD counts.

The complete original audit qualifier remains byte-for-byte unchanged. Its
successor runner changes only the carrier path and five qualification symbol
aliases; the complete predecessor runner is recoverable.

## Remaining collector work

These components do not establish a complete hardware/network/service helper
or public route. Remaining work includes the full collector state machines,
glob ordering and error prefixes, original Python JSON parsing/formatting
semantics, startup locale/encoding selection, standalone native packing,
remote installation and actual public caller qualification.

The current text program qualifies UTF-8 decoding only. Actual original
Python startup also supports ASCII and may mutate LC_CTYPE for child processes.
The original whole read/cmd functions have been observed under thirteen explicit
startup environments. LC_ALL=C with PYTHONUTF8=0 remains ASCII; LC_CTYPE=C
without LC_ALL can be coerced to C.UTF-8; disabling coercion and UTF-8 mode
keeps ASCII. Warning and filesystem-surrogate behavior also matter. The
native startup/codec successor must close this domain before a final helper
uses these components as a complete original replacement.
