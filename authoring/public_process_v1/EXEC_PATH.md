# Direct SSH exec search owner

This is a separately identified private Runtime component for the default direct
process-read/status route. It does not register either public tool. The existing
pool opt-in route and its no-fallback behavior are outside this component.

## Why the derived actor exists

The retained Rust caller builds the fixed SSH command with ssh_base. Its Linux
pre-exec hook selects the Rust fork/exec path, and the captured environment is
used by libc execvp. The original HIA actor's physical capsule invokes execve
directly. A bare program name therefore needs the original PATH search before
that actor can reproduce the default public caller.

exec_path.pseudo owns these decisions in HIA: unset/default PATH, empty and
relative segments, slash-qualified programs, candidate selection, remembered
EACCES, the original recoverable/fatal errno classification, and the same-child
/bin/sh fallback after ENOEXEC. It accepts the original immutable HSDCMD01
command. It neither checks access in advance nor spawns another process.

The fixed authority is Rust 1.95.0, commit
59807616e1fa2540724bfbac14d7976d7e4a3860, with the complete original ssh_base
and Linux pre-exec block. author_exec_path.py records the exact Runtime,
Rust std and inspected glibc source hashes. Qualification executes the actual
Rust command on the host and compares every actual exec path/errno with HIA;
the host libc version is recorded, rather than assumed to equal the inspected
source version.

## Distinct source, image and handshake identities

The original native source manifest, five HIA images, actor object, builder and
historical qualification remain unchanged. The new CI-only builder admits the
complete original artifact 14389864062 from successful run 44221030467: all
128 archive files, the 21 current production source files, all five original
image/source/composition bindings, and both original ELF/object identities.

The derived actor retains four original HIA images and compiles two new images
with the declared service compiler and its complete native cold admission:

| New image | HIA source | Role |
| --- | --- | --- |
| direct-exec-path | staged/public_process_exec_path_v1.hepta | Candidate and shell-action continuation |
| direct-exec-path-admission | staged/public_process_exec_path_admission_v1.hepta | Original admission plus explicitly failed spawn with errno 0 |

The second source is derived reversibly from the complete pinned original
native/ssh_request_admission.hepta. Besides its program name, exactly one
predicate changes inside the already selected failed-spawn branch. It removes
the rejection of zero while retaining the 4095 upper bound. Request identity,
generation, effect sequence, success capability and guard ownership logic stay
byte-for-byte intact. Raw differential controls retain the old zero-errno
refusal and verify the new explicit-failure acceptance.

A real Rust/libc boundary, not a synthetic expected value, requires this
variant: one oversized PATH component can finish with no exec attempts and
report a failed spawn whose raw errno is zero. The physical capsule encodes this
case as the private eight-byte handshake value 4096. EOF remains the successful
exec indication. After the parent has read the complete failure value and
actually reaped that same child, ownership maps 4096 back to zero before the new
HIA admission call. The final failed-spawn capture is kind 1, reason 105,
errno 0. The token is never sent as a syscall errno or a public JSON field.

The builder records three reversible source edits with before/after hashes:
the original exec syscall becomes a call into the HIA continuation carrier;
the private complete-handshake bound admits 4096; and the already reaped failure
branch decodes that value. Original uncertain-read, uncertain-reap, cleanup,
cancellation, registration and guard paths are preserved.

## Frame and capacity contract

The output is 64 bytes with magic HSEXR001. Kind 0 is terminal failure, kind 1
requests exec of a selected candidate, and kind 2 requests the shell fallback.
Sequence, buffer selector, candidate offset/length and terminal errno occupy
the remaining fields. The immutable input or the 8192-byte private workspace
holds the candidate. The mechanical assembly checks the entire 64-bit return value, extents and the
terminating NUL before using either location.

An actual failed exec supplies only the matching sequence and its real errno
at workspace offsets 128, 136 and 144 (reserved zero). Successful exec never
returns. Short output or workspace capacities are rejected before mutation.
No continuation is retried by reopening input or resetting the original caller
deadline.

## Construction and qualification

The additive workflow .github/workflows/hia-observation-direct-v1.yml runs
only for changes to this component on the active integration branch. It uses
the existing complete current-source selection and original native cold
owner/transport reader, preserving its budgets. A second real GitHub Actions
job downloads the exact original archive, builds the separately named
native/ssh-direct-exec-path.o, and compares the actor with Rust under strace.
The inspection ELF is never invoked.

tests/hia_native/public_process_observation/qualify_exec_path.py provides two
clearly separated modes. With policy/admission manifests and the complete cold
admission it runs 32 actual Rust exec cases, HIA action replay, and 15 original
versus derived admission controls. With --actor-build it additionally loads
the object from the new construction and compares actual native execution.
Seven direct mechanical bridge controls reject high return bits, reserved fields,
bad magic and invalid errno, and retain the private zero-errno encoding. A retained
low-word-only bridge negative control reproduces both high-bit acceptance faults.
Before any actor application, the CI reader binds the invocation and complete
source/image/compiler/original archive tuple. Eight crossed-construction controls
must refuse, and the complete tuple is read again after execution.
The oversized-only case records the child failure write, parent failure read,
confirmed wait/reap, and final errno-zero capture. Result JSON states
actual_ci_actor and public_route_qualified explicitly.

The fixtures cover configured SSH arguments, PATH unset/empty/relative/empty
segments, slash paths, executable and non-executable files, directories,
missing interpreters, EACCES priority, ENOTDIR, fatal ELOOP, ENOEXEC shell
fallback, long and oversized PATH components, and non-UTF8 directory bytes.
They use local executable fixtures, with no real SSH network session.

The complete original artifact has a finite GitHub retention period. This
workflow is a source-bound integration build and application gate; it does not
claim a new permanent release recipe or replace a distribution receipt.
