# Full90 transport: narrow independent static review

Reviewer: /root/native_snapshot.
Reviewed runtime manifest: d9ac40251c836807285f6603eed93c85b7a1e212.
Status: PASS_STATIC_TRANSPORT_SCOPE_METADATA_ADMISSION_REQUIRED.
No source, protocol, gate, key, resource limit or shell layer was changed.

## Scope and identities

The review reads remote_guard.py, both Mac transports, source staging, both
request/envelope pairs, the amendment, source seal, fixed run plan and the
controller's admission/deadline/claim path. It does not repeat the numerical
CE/Brier mathematics already assigned to the other reviewers.

Core transport identities:
- remote_guard.py: 418024fe503efdb1b5c57591d711dc00c07bb444d8c9a7abcd1bee9aa6c81e64
- mac_stage_transport.py: a4896390064f2278952b2e8a8d7de5958143ff388a6aeb1c832fc510a955ce21
- mac_science_transport.py: 934331b4d487242e5a18d3472309934d6bf937989a9a6f1c8da80ddc5212fd3d
- MAC_STAGE_REQUEST.json: 68f73585edddffd78e799dec939373681886432f8590a95badbdfc87c1f619c5
- MAC_SCIENCE_REQUEST.json: 13660d25e90ba794478d247b8f53cc7eb2b0c416ca98eb1e29092170c6e639e4
- original scientific entry: 077e9743dd55ae55d81b07f0291c27257f840a3b22a7a35e4e6b6ed5bf6d3563
- run plan: 0a13ca899d9a8ed4d2c5f60cff57cc407a1a2fa75c1f49be106bb1509098f7d4

The two Mac source texts differ only in EXPECTED_PHASE. Their embedded guard
matches the exact reviewed guard. Each envelope is one newline-terminated JSON
frame, each request embeds the exact corresponding transport, and the frozen
stdin bytes/hash and remote argv/cwd agree. The staging bundle's 18 source
members match the manifest bytes and SHA values. No source module was imported.

## READY then GO, separately for staging and science

The Mac transport creates its exclusive phase directory before a single SSH
Popen. The remote guard validates the frozen envelope, original interpreter,
argv/cwd and phase identity, creates its exclusive remote owner directory,
fsyncs the route directory and retained owner files, then emits READY with the
same phase/owner/envelope SHA. It has not forked the target at READY.

Mac accepts only one matching READY after all envelope bytes have been written.
It records and file-fsyncs GO intent before appending any GO bytes. Both receipt
of READY and every GO write must occur before the original Mac STARTED+15s.
Only a complete exact GO line releases the remote fork. Missing, wrong or
unreleased GO fails without target fork; transport uncertainty after intent is
classified for inspection of that same owner, not as proof of zero work.

This does not assume synchronized Mac/ROG clocks. It also does not promise that
a byte written before the Mac deadline is physically delivered instantaneously:
the remote guard's own entry-based hard deadline independently bounds it.

Science additionally requires the original STAGING_RECEIPT to pass with the
same bundle and the stage OWNER_FINAL to confirm exit zero, observed child
status, no failure and no watchdog. It preserves the original scientific OUT
and refuses an existing attempt_v1. The controller itself uses exclusive mkdir
before its scientific input path. A successful staging receipt is not science
GO; root must independently collect it and authorize the separate science
request.

## Deadlines and actual remote resources

The remote guard fixes started at its own entry. It explicitly sets run_start
to that original started value after GO; the release never creates a fresh
wall-time budget. The watchdog's elapsed time and final hard alarm use that
same origin. The original scientific controller retains its separate 1800s
inner timer; its finalization can clear that timer without clearing the guard's
independent alarm.

| Phase | Remote child watch | TERM grace | Remote hard alarm | Mac outer | H outer |
|---|---:|---:|---:|---:|---:|
| staging | 150s | 3s | 158s | 175s | 180s |
| science | 2360s | 5s | 2370s | 2390s | 2400s |

The scientific child is admitted on ROG, before actual execv, to one allowed
logical CPU, 4 GiB RLIMIT_AS and 2350s RLIMIT_CPU, with explicit limit readback
and thread environment values of one. Staging uses 512 MiB/150 CPU seconds.
The separate guard uses 128 MiB and 10/20 CPU seconds. The child's private
process group is owned by this guard; termination targets that owned group.
Mac limits are not misrepresented as remote limits. Four GiB is correctly
described as the scientific process address-space ceiling, not a collective
cgroup memory guarantee.

A late timeout or missing final receipt is not completion or quiescence proof.
The transport's exit-zero classification still says artifacts need collection;
science success or a mathematical certificate must come from the original
retained scientific results.

## Storage and no-retry decision

The 268435456-byte (256 MiB) minimum remains unchanged:
1. staging checks it before creating the source directory;
2. staging checks it again after all bound source/runtime/input hashing;
3. the scientific controller checks it before retained input arithmetic.

The third check precedes load_fixed and numerical package imports. It does not
reserve capacity against unrelated concurrent writers; a later disk failure
must preserve partial evidence and cannot authorize retry. The parent currently
reports zero free bytes. This review performed no host probe and cannot certify
capacity recovery. That reported state is inadmissible for full90 staging and
science. Do not lower the gate.

The fixed phase directories, original science claim and one-Popen/no-loop
structure support one invocation per authorized request. Unknown or failed
transport may inspect only the original job/owner and retained paths. There is
no automatic retry, new key, alternate host/alias, new OUT or revival of the
withdrawn direct-ROG request.

## Limited durability observation

ROG owner/metadata writes flush and fsync files and parent directories. Mac
write_new file-fsyncs and reads back its files but does not fsync the containing
directory. I therefore accept the stated file-fsync/readback and no-retry
contract, not a stronger claim that the Mac pathname survives arbitrary power
loss. No retry decision may be inferred from a missing Mac pathname. The
remote owner gate and strict same-owner inspection rule remain mandatory.

## Recommendation

No blocking source defect was found within this narrow transport scope.
Recommend the one metadata staging request only after root publication/readback
and actual capacity recovery to at least 256 MiB. The one scientific request
requires the successful original metadata/owner receipts and a separate root
GO. This static review supplies neither current storage admission nor execution
permission. No added wrapper, relaxed gate or numerical requalification is
recommended.

Actual reviewer work: Git/source reads and JavaScript JSON/hash comparisons.
New H jobs, Python AST executions, imports of reviewed source, compiles,
numerical calls, solver/model/native calls, input-array decodes and ref updates:
all zero.
