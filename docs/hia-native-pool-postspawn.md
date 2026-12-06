# Native pool postspawn observation

This component implements the complete original `Waiting::run_with` policy in
`src/mcp/runtime/ssh_observation_postspawn.rs`. It obtains the actual Child,
identity images, shared statx anchor and signal-pidfd presence through a private
loan from the existing native OwnedChild. The constructor copies the registry's
first successful identity and the exact expected argument bytes. Public requests
cannot supply a PID, descriptor, identity, callback, or scheduler state.

## Qualified behavior and limits

The final qualification is a private component qualification. The original Rust
closure uses Rust 1.95.0 and the original complete OwnedChild and postspawn
methods, actual Tokio Child and async mutex, and the actual resolved dependency
features. The original nine postspawn tests ran unchanged and passed. Another
26 tests were compiled with that crate but filtered from this invocation; they
are not counted as executed by this component's original-test command.

The final behavior gate compared 30 original Rust executions with the new native
owner using an explicit observation and scheduler test capability. It also
compared four original executions with the unmodified production carrier's real
process identity reads. All 34 results were compared with strict JSON types,
complete diagnostics, original error precedence, and the complete identity
fields. A process birth value is normalized in advance as the observed birth
minus that fixture's actual initial birth; uid, device, inode and argument bytes
are unmodified. For the single `empty-until-deadline` mode, both sample counts
must be positive but their equality is not required, because the count depends
on real elapsed time. All other observation-count comparisons remain exact.

The final gate additionally executed 118 controls: 63 actual HIA return/frame
mutations, one reentrant BUSY observation, 12 invalid private inputs, 22
constructor rejections, one constructor-loan cleanup, four unpolled/Pending
drop paths, three registration rollback/retry paths, six full-u64 callback
rejections, four actual try-wait frame rejections, and two isolated real FD 0
processes. The latter cover the internal reaper pidfd at FD 0 and the separate
signal pidfd at FD 0 after moving the internal pidfd to a high descriptor.
The parent binds each child result and trace before the final evidence reread.

These controls use deliberately private test producers. They do not establish
production UnixChild/reaper, complete Tokio scheduler, Core registry/activity,
an actual empty-argv startup race, or public pool route qualification. Those
claims remain false. The component does not implement `Arc`'s concurrent last
reference protocol or generic typed-anyhow equivalence.

## Original sequencing

The HIA policy retains the original initial delay of 1 ms, doubling through
2/4/8/16 ms to a maximum of 20 ms. It retains both biased select expressions,
their cooperative-budget observations, cancellation/stop ordering, and the
original absolute timeout. It does not refresh the deadline between polls.

Every actual identity observation stays between the original two `try_wait`
calls while holding the same Child mutex. A terminal first wait prevents a
process-identity read. Identity errors, terminal results, cancellation, stop and
lock deadline retain the original ordering. A successful native Child wait is
the only authority that marks the private OwnedChild as reaped.

The native carrier only executes HIA-requested effects, transports the complete
frames, and owns its guarded memory and request bookkeeping. Child and scheduler
capabilities remain explicit private producer inputs. All HIA and callback
returns are checked at full u64 width. Logical return size and complete output
extent are checked independently. Output is copied before a growth or release
can invalidate a borrowed buffer. Terminal output is stable across rereads.

## Private ABI and lifetime

The complete contract is in `pool_postspawn_native_bridge.h`. The request API is:

```c
uint64_t runtime_pool_postspawn_new_native(
    pool_image postspawn,
    struct pool_owned_child_native *owned,
    const struct pool_postspawn_scheduler *scheduler,
    const struct pool_native_result *initial_identity,
    const void *expected, uint64_t expected_bytes,
    uint64_t ssh_dev, uint64_t ssh_ino,
    uint64_t deadline_low, uint64_t deadline_high,
    struct pool_postspawn_native_request **out);
uint64_t runtime_pool_postspawn_poll_native(struct pool_postspawn_native_request *);
uint64_t runtime_pool_postspawn_result_native(
    const struct pool_postspawn_native_request *, const void **, uint64_t *);
uint64_t runtime_pool_postspawn_drop_native(struct pool_postspawn_native_request *);
uint64_t runtime_pool_postspawn_free_native(struct pool_postspawn_native_request *);
```

`new` creates an unpolled request. The actual registry supplies a complete
successful `HPOIR001` identity frame and the Profile's SSH device/inode. The
actual OwnedChild and scheduler capabilities, their images, and the shared
anchor must outlive the request. The existing OwnedChild request count protects
this loan under its documented quiescent owner teardown contract. It does not
authorize simultaneous owner destruction and creation of new requests.

The checked whole-source projection appends exactly three producer-only
functions to the complete original OwnedChild translation unit: loan, reaped,
and release. It does not replace any original method. Link that derived unit
once; do not also link a second copy of the original OwnedChild definitions.

`drop` retires this request's selection/timer and its queued or acquired FIFO
guard. It does not signal or close the borrowed Child, release Core activity,
or remove the registry entry. `free` releases the OwnedChild loan after request
cleanup and after the consumer has finished with borrowed result bytes. A
failed retirement leaves the request available for the documented retry; the
caller must not free borrowed owners around that outstanding request.

## Scheduler registration contract

The private scheduler has a context and eight operations: `is_cancelled`,
`is_stopped`, `selection_new`, `selection_drop`, `poll_budget`, `cancel_poll`,
`stop_poll`, and `timer_poll`. It borrows the real request cancellation token
and the same pool stop token. A value of Pending must correspond to the actual
scheduler or underlying future; it is not a public flag or an artificial delay.

`selection_new` creates the cancellation futures and either the original Sleep
(kind 1) or timeout delay (kind 2), without polling them. It is failure-atomic:
every nonzero return leaves no registration or timer for that key. A producer
that fails after partial registration must roll back its own partial state
before returning failure. The carrier sets its active-selection marker only
after a zero return. Each successful new has exactly one successful drop.
A failed `selection_drop` keeps the complete active record available for retry.

This contract fixes the v1 defect found by independent review, where the marker
was set before `selection_new` succeeded. The original v1 source and its PASS
report are retained as the limited earlier execution, not relabelled as proof
of this failure path. Final v2 exercised failure before registration, failure
after an actual registration followed by producer rollback, and a failed drop
followed by successful retry.

`poll_budget` is the actual `select!` cooperative-budget observation (0 Pending,
1 allowed). Cancellation, stop and timer polls also return only 0 or 1. The
timer's unconstrained argument retains the original timeout's budget-before/
budget-after behavior. Full-width malformed callback results are rejected.

## Result frame

`HPOPSR01` has a logical return of 128 bytes and a complete extent of
`128 + identity_bytes + diagnostic_bytes`. Its sixteen little-endian u64 words
are:

| Offset | Meaning |
| --- | --- |
| 0 | `HPOPSR01` magic |
| 8 | outcome: 0 success, 1 error |
| 16 | terminal flag |
| 24 | identity byte count |
| 32 | error origin: 0 none, 1 literal, 2 I/O, 3 identity, 4 lock deadline |
| 40 | errno |
| 48 | diagnostic byte count |
| 56 | sequence |
| 64 | identity error kind |
| 72–120 | seven reserved zero words |

Success identity bytes contain a complete successful `HPOIR001` frame. An error
contains neither identity nor terminal authority and retains the complete
original diagnostic. This ABI is a private capability result, not a public
wire request or a replacement for the pool's complete result type.

## Reproduction from the repository

The source layout is a data-copy recipe. It maps repository paths to the exact
flat names consumed by the preserved builders. It checks complete bytes, file
identity and independent inodes, then rereads inputs and outputs. Running this
copy operation does not qualify a component in the new repository layout.
The execution described above used the recorded qualification directories.

Set `R` to a complete clean Runtime checkout, `H` to the exact 6056 compiler
checkout, `COLD` to its genuine cold receipt, `STD` to the Rust 1.95 library
source directory, `REG` to its admitted Cargo registry source root, and `TC`
to the actual Rust 1.95 toolchain. Set `O` to a new short, caller-owned output
root. The original builder creates `psq-2c241863-v3` under `O`'s parent for
Unix-socket tests; choose that parent so the resulting socket paths fit the
platform's original limit, and do not run competing replays in that parent.

```sh
T="$R/tests/hia_native/public_process_observation"
python3 -I -B "$T/prepare_pool_startup_sources.py" \
  --runtime "$R" --layout "$T/pool_postspawn_source_layout.json" \
  --output "$O/inputs"
I="$O/inputs"
python3 -I -B "$I/postspawn/author_pool_postspawn.py" \
  --runtime "$R" --hepta "$H" --rust-library "$STD" \
  --cargo-registry "$REG" --output "$O/authored"
python3 -I -B "$I/postspawn/build_pool_postspawn_native.py" \
  --original-native-builder "$I/owned/build_pool_owned_child_native.py" \
  --source "$I/owned" --support "$I/support/status_helpers_native_support.py" \
  --runtime "$R" --hepta "$H" --cold "$COLD" \
  --rust-library "$STD" --cargo-registry "$REG" \
  --authored "$I/owned-authored" --identity-source "$I/identity" \
  --identity-authored "$I/identity-authored" \
  --postspawn-source "$I/postspawn" --postspawn-authored "$O/authored" \
  --output "$O/native"
python3 -I -B "$I/original/build_pool_postspawn_original.py" \
  --profile-builder "$T/build_pool_profile_capability_original.py" \
  --runtime "$R" --rust-toolchain "$TC" --source "$I/original" \
  --support "$I/support/status_helpers_native_support.py" --output "$O/original"
python3 -I -B "$I/gate/qualify_pool_postspawn.py" \
  --runtime "$R" --source "$I/gate" \
  --support "$I/support/status_helpers_native_support.py" \
  --identity-gate "$I/gate/retained_identity_qualifier.py" \
  --build "$O/native" --original "$O/original" --output "$O/qualification"
```

Use the complete fixed tool/source tuple admitted by these scripts. The normal
builders enforce the original compiler, cold-loader, source and image checks;
do not change those checks or insert a substitute image. The actual final
carrier `.S` is the complete GCC-generated AT&T translation unit. When an
integration prefix uses Intel syntax, put explicit syntax switches around its
unaltered bytes. The checked native build contains five actual images
(methods, identity, metadata, errno text and postspawn), with no dynamic
interpreter, relocation or writable static carrier section.

## Evidence identity

All values below refer to complete reports, not stdout summaries:

| Report | Bytes | SHA-256 |
| --- | ---: | --- |
| Native v2 | 160979 | `76ed18244e5b347ad5b18b128500482ff96e64496ca2c090d59030d8759cab06` |
| Original v3 | 4737478 | `eab2fe8ac04e791b08476411b92f36ca409974dfc6cfe6be08b8e46b6b5f933a` |
| Behavior v2 | 4899478 | `8c1ea852609376195edc2d58df5e776a72352b259e7f978ef55d0b8ed699ec73` |

The final behavior report binds 9,091 inputs at completion. The complete
evidence export contains 863 files and 18,183,209 bytes, including the two
preserved original-builder failures (missing test directory, then missing
original test dependencies), v1 reports, command streams and every final case.
Its xz archive is 669,588 bytes with SHA-256
`6277f3098e695aa22b3eab426c0958eb294b92b177406d3351d8aee2a50f3a62`.
All seven original reports and all archive members were fully read and checked.
The publication metadata separately identifies each source that appears in the
final execution inputs and the new documentation/layout-only files.
