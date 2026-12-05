# Process read and status reference binding

This HIA component is for the existing `process_read` and `process_status`
contracts. It is not registered in the public engine yet. The similarly
named Hepta `hia_job_status_v1` API requires a different identity and argument
schema; it cannot replace either Runtime tool. The existing Hepta
`hia-job-observation` executable is the reusable remote observation owner.

## Private call sequence

The private `observation_preflight` continuation now owns steps 1–3 and
prepares the wire plan in step 4. It receives `PJOGQ001`, u64 kind,
installed pooling selection, raw argument extent, and a zero word, then
the argument bytes. This is not a public endpoint. The existing native
Value child canonicalizes those bytes before the typed child sees them.
Typed diagnostics are returned without the RMCP prefix; the public
formatter will add the prefix once.

The continuation gets the trusted state root from configuration operation 6
after validating the job ID. It only asks the directory owner to prepare
that root's `jobs` directory, then opens the exact bound filename through
the existing record I/O owner. The filesystem failure around the record
itself is reported with the original `load_record` context. The
directory owner's failure remains separate. After record projection,
operation 16 is read once; both stored-host queries use that one frozen
snapshot and the stored name. Neither the caller's host nor a path field
can select the configuration or registry.

The directory child uses `PJODQ001` for the exact configured `jobs`
path. It calls the retained native `shell_capture_mkdir` owner instead of
reimplementing recursive creation in host code. The child projects success
or the original Rust error through its `HRCFGM01` result; it uses the
existing native errno image for OS errors. The pinned mkdir owner retains
the attempt order, mode, symlink/directory handling, and typed statx cache.
Installed code must associate the serial cache observation with the
actual process cache and own the blocking effects; the private test host
owns only its test operations.

The result is `PJOGR001` followed by seven u64s: outcome (0 ready,
1 business diagnostic, 2 typed diagnostic), kind, and five byte extents.
The spans are the wire plan or diagnostic, typed parameters, projected
record, configured host profile, and (native routes only) configured five
role pins. This is a plan, not an installed release admission or transport
effect. The request owner validates each child reply against the current
sequence. A cancellation ends the preflight, and growth may not replay
directory preparation or record I/O.

The gateway must run these stages in order. None of these plans grants a
connector permission or authorizes a launch:

1. Decode public arguments with `public_process_observation_params_v1`
   (kind 1 or 2).
   Invoke the binding with only that successful projection. It validates the
   job ID and returns the exact filename including `.json`. Join it under the
   trusted controller's job registry, not a path from the request. Read it
   with the existing record I/O owner; render read errors and validate the
   whole object and filename identity with the existing record decoder.
2. Invoke the binding with the same params and successful record projection.
   Pass the returned **stored** host and the current configuration owner's
   private operation-16 result to `public_process_observation_profile_v1`.
   Do not look up the caller-supplied host in its place.
3. Invoke the binding with both projections and the result of that lookup.
   It checks the SSH target, remote job directory, execution mode, and only
   then the requested vs. stored host. The remote state path uses the original
   trailing-slash rules. Return a refusal without transport on any failure.
4. The binding produces the exact `HIAJOBQ1` body. Native status is a
   single snapshot with flags 63 and the original 10-second transport
   limit. Do not submit it until the status schedule has admitted the
   deployment's six facts, completed preflight, and opened its poll window.
   Read
   retains both unsigned byte offsets and the 15-second limit. Preserve the
   installed artifact pins, absolute deadline, transport/cancellation owner
   and status projection in the gateway. A legacy route tag does not dispatch
   legacy code or permit fallback from a refused native profile. Keep the
   original caller limit separately for the legacy system jobctl wire.
5. After successful transport, Value decoding and (for status) terminal or
   lifecycle projection, produce the completion event. Freeze the configured
   audit destination and event before handing them to the append owner.
   Cancellation after that handoff must not cancel the owned append. The
   public reply awaits the append verdict; a failed append does not discard
   the observation, change its cursors or imply replay. Transport or
   projection errors do not enter completion.

The request is `PJBOQ001`, then three little-endian u64 lengths (params,
record, profile), then those byte spans. The private profile capsule is
`PJBOP001` followed by seven u64s: execution mode (0 isolated, 1 operator),
native profile present, observation pooling selected, stored host byte
length, target byte length, state path byte length, found. Its trailing bytes
are the stored host, configured target, and configured remote state path.
An absent host retains its name with found=0 and no target, path, mode, or
native profile. This capsule is from the trusted configuration owner only;
it is not a public input and does not claim artifact admission.

The response has a 64-byte header: `PJBOR001`, status, plan, body extent,
diagnostic number, deadline seconds, and two reserved zero words. A success
plan is 1 (filename), 2 (stored host), 3 (native observation frame), 4 (system
jobctl), or 5 (other legacy observation). Failure status 1 carries the
original diagnostic text. Capacity status 2 carries the required body bytes
and no body; the minimum workspace is 192 bytes. Malformed private frames
return `0xffffffff`.

### Read and status typed arguments

The observation parser has private request/response magics `PJOPQ001` and
`PJOPR001`. It accepts only read (kind 1) and status (kind 2). Its JSON
semantics, diagnostic and capacity frames, and 256-byte typed header
otherwise match the original `PJPRQ001` / `PJPRR001` parser. For a
successful read, byte 88 holds the u64 presence bit for an explicit non-null
caller limit, and byte 96 holds its original u64 value. Missing and null
remain absent; zero remains present. The original normalized limit at byte
48 is still capped at 16384. The legacy system jobctl codec needs the raw
value; native and legacy operator read keep the cap. Status cannot carry
read offsets or a caller limit.

The binding accepts the original typed success frame for private reference
comparisons, but a gateway must retain the new typed frame when routing a
legacy system read. Both variants must have exactly the declared host and
job spans and zero unused header words. Neither frame is a public input.

The configuration projection consumes `HPCFQ001`, u64 stored-name length,
u64 snapshot length, u64 observation-pool selection, stored-name bytes, and
the exact private operation-16 response. It returns the `PJBOP001` capsule
directly on success, or forwards the original `HRCFGM01` error frame without
altering its diagnostic. It imports the complete native_jobs-aware arena
validator, so individual field spans are not trusted before arena admission.
Observation does not require `allow_execute` or operator mode. The native
profile presence flag is not a substitute for admitted artifact pins. The
input arena must come from the same installed configuration owner, rather
than a client-provided snapshot or a fresh config reload.

`HPCNQ001` uses the same operation-16 snapshot and exact stored-name bytes,
with a zero reserved word in place of the pooling flag. This private lookup
returns `PJBNP001` with three words: state, platform (0 Linux, 1 macOS),
and packed span byte count. State 0 is no exact configured name; state 1
is a configured legacy host without a native profile. Both end at 32 bytes.
State 2 carries ten u64 lengths, then each configured executable and SHA
in entry, submit, observation, cancel, and launcher order, for comparison
against the entire installed release. The result preserves exact configured
bytes and does not certify the release or open any role. It must not be
inferred from the SSH alias or from just the observation pin. Typed-arena
validation and the original configuration error propagation are shared
with `HPCFQ001`.

## Observation completion

`PJOCP001` is a 48-byte header: mode, host length, job ID length, argument,
and extent (all little-endian u64), followed by the host and job ID bytes.

- Mode 1 uses the original request host and job ID. The argument is 1 for
  `process_read` or 2 for `process_status`; extent is the real frozen
  wall-clock timestamp in milliseconds. There is no trailing payload.
  The reply is the original sorted JSONL event with a single final newline.
- Mode 2 uses the **stored** identity for the non-object fallback. The
  argument is the settled durability verdict (1 only for a completed audit,
  otherwise 0). Extent is the length of the immediately following compact
  canonical Value from the trusted HIA JSON/projection owner. This input is
  not raw HTTP, SSH or user bytes. It must already have the original
  serde_json number, escaping, key order and duplicate-key semantics.
  The reply is compact Value JSON for the existing HIA pretty formatter.
  An object preserves all unrelated fields, including any existing
  `audit_warning` on success. Append failure replaces that warning with the
  fixed redacted text; nested keys and original cursors are unchanged.

The HIA leaf returns the total extent of its `HRCFGM01` frame (status and
category zero, payload length at byte 24), `0xfffffffe` if the output needs
more space, or `0xffffffff` on invalid private framing. No caller-supplied
append diagnostics can enter the result. This leaf does not open a file,
perform the append, own cancellation or authorize public activation.

### Frozen-event append

`HPOAQ001` is an internal request to the HIA audit continuation: version 1,
configured state-root byte length, frozen JSONL byte length, four zero words,
then the absolute state root and exact event line. The line must be produced
by completion mode 1, not synthesized by transport. The continuation copies
the frozen line before the first file effect, rather than taking a second
clock reading after it gets the file lock. The original audit binding,
one-line append, data sync, directory sync, namespace checks, suspension
and cleanup remain in the retained HIA owner. In observation mode the first
nonblocking lock attempt happens before any permission change. Contention
returns a failed verdict without writing or retrying. Under the lock, the
fixed active-intent marker (including a dangling symlink) blocks append.
The original
`HBAUQ001` admissions and clock path remain available.

Only the final empty success frame permits `audit_recorded: true`. A wait
is not a verdict. If the append fails after a write, the bytes may still be
present; do not truncate, replay or report a successful audit. When the
public caller disconnects, the eventual owner must continue the transferred
append, rather than cancelling its suspended frame or submitting it again.

### Terminal status projection

The terminal leaf consumes the original compact serde-compatible Value from
the native JSON owner. `PJTOQ001` has six little-endian words after its
magic: phase, capability flags, stored job-ID length, Value length, child
reply length, and zero. The payload contains the stored job ID, the same
canonical Value on every phase, and the reply selected by the preceding
phase. The flags identify whether a terminal witness is required and whether
the raw receipt classifier was admitted. They are frozen by the gateway,
never supplied by request JSON or the remote observer.

`PJTOR001` carries an action, payload length and reserved zero. A return
of `0xffffffff` rejects private framing; `0xfffffffe` needs more output
space. Action 0 carries the final Value; action 5 is the original redacted
terminal-unavailable error. The other actions request exactly one child:

- Action 1 carries the original, decoded witness receipt bytes. Parse them
  with the native JSON owner under the existing raw-size limit and resume in
  phase 1 with the canonical Value (empty on decode failure). The HIA leaf
  compares the displayed receipt and parsed witness before taking a witness
  decision. Canonical comparison treats signed floating-point zero as equal
  but distinguishes integer zero and never changes the raw receipt bytes.
- Action 2 carries the exact `HIAJWC01` identity/digest request. Phase 2
  admits the `HIAJWR01` witness decision; unsupported, mismatched, or
  unavailable evidence yields the original nonauthoritative finalizing
  state, never automatic retry or a fabricated terminal outcome.
- Action 3 carries the original `HIAJTS01` legacy facts request. Action 4
  carries the exact raw witness receipt, not its canonical copy. Phase 3
  consumes the admitted `HIAJTV01` result. The raw classifier's specified
  refusal counts produce the original pending state; invalid replies are
  errors. The owner must check transport status and the raw classifier's
  complete count prefix before handing the reply to this leaf.

Only the trusted gateway may advance phases and associate replies with
requests. Reconstructing a continuation from public input would bypass
earlier witness checks. This leaf does not select release capabilities,
own remote transport, perform lifecycle projection, or publish an audit.

### Systemd lifecycle projection

`PJLOQ001` carries six little-endian words after its magic: phase, the
frozen lifecycle-owner admission flag, stored job-ID length, canonical Value
length, child reply length, and zero. The payload order is the stored job ID,
the same Value on every phase, and the previous child reply. The Value can
come directly from the native JSON owner or from terminal projection when
the route selects both. A Value without a lifecycle envelope passes through.

`PJLOR001` has the same extent/status convention as the terminal formatter.
Its actions are 0 (final Value), 1 (exact `HIAJOQ01` ownership request),
2 (exact `HIAJSS01` lifecycle classification request), and 3 (redacted
lifecycle-unavailable error). Phase 1 accepts the admitted `HIAJOR01`
reply. The legacy facts branch skips phase 1. Phase 2 accepts the admitted
`HIAJSV01` reply and renders the original Value. The gateway checks
child transport status and associates each reply with the exact prior
request; callers may not submit phase or capability fields.

Owner and incarnation mismatches remain nonauthoritative. Missing terminal
evidence remains unknown with automatic retry disabled. For an authoritative
exit the result keeps the exact signed code and original properties. The
HIA leaf preserves the old 256-byte owner fields, 128-byte state fields and
Rust Unicode trim plus signed-integer parsing, including overflow fallback.
It does not look up a live PID, alter systemd, or decide what to launch.

### Status selection and poll continuation

`PJSOQ001` holds eight little-endian words after the magic: phase, bound
route (3 native, 4 system jobctl, 5 legacy operator), capability/plan flags,
wait seconds, elapsed nanoseconds, body length, child reply length, and
zero. The body and reply follow in that order. `PJSOR001` returns action,
argument, payload length, plan flags, and zero. A short output or invalid
private frame returns the same explicit error codes as the other leaves.

- **Phase 0 — plan.** The flags are trusted release selections, bits 0–5
  for terminal, lifecycle, witness, poll, raw receipt, and lifecycle owner.
  The body is the stored idempotency key, never caller or observer input.
  Action 0 returns the per-observation remote wait, plus a payload of
  transport deadline seconds, six wire flags, and required preflight bits.
  The returned plan flags are, from bit 0, native poll, controller poll,
  terminal, lifecycle, witness, raw receipt, and lifecycle owner. Run
  preflight in witness, terminal, lifecycle order, stopping on the original
  admission error. Pooled vs. unpooled transport remains a binding decision.
- **Phases 1 and 2 — open a window.** Phase 1 takes the original, unclamped
  caller wait. The native policy requests the original 72-byte `HIAJPL01`
  stage 0 (action 1); phase 2 takes the exact admitted `HIAJPO01` reply.
  Action 2 returns the resulting seconds. The legacy local poll clips at 30
  without a child; a direct legacy operator call skips these phases, because
  the remote owner waits. Take the monotonic start only after opening a
  controller window, not at route dispatch.
- **Phase 5 — native submission check.** After the window, before any
  native snapshot, action 6 admits the existing status frame only if all
  six facts are available (argument 63). Missing receipt or lifecycle
  facts is action 5, error 2: the same no-fallback native profile refusal.
- **Phases 3 and 4 — handle a successful snapshot.** Supply the frozen
  window, real elapsed nanoseconds, and canonical Value after terminal
  then lifecycle projection. Native policy emits `HIAJPL01` stage 1 for
  system jobctl or stage 2 for operators; use phase 4 for the exact
  admitted result. On failed classifier transport, resume with no reply
  bytes, not a fabricated decision. Action 3 returns the original Value or
  its original lost state/reason update; explicit unconfirmed terminal
  publication is never marked lost. Action 4 requests the original 100 ms
  sleep; after it, take the next snapshot before checking the elapsed
  budget again. Action 5, error 1 is the original poll-unavailable class.

The gateway owns phase and reply association, request cancellation, and
transport admission. It must not call snapshot/append on a failure and must
not keep polling a cancelled observation. After the separate append owner
accepts a frozen event, caller cancellation no longer owns that append.
This leaf neither sleeps nor opens a connection.

### Legacy compatibility control bytes

`PJLWQ001` accepts only an already-bound route 4 or 5, never a rejected
native route. Its sixteen little-endian words are route, tool (1 read or 2
status), pooling selected, scheduled remote wait, scheduled six-bit facts,
stdout offset, stderr offset, caller-limit presence, caller-limit value,
digest presence, job-ID length, directory length, unit length, digest
length, fixed command byte length, and zero. Exact stored job ID, directory,
unit and digest bytes follow. System jobctl does not need the last three
spans. The command comes from the existing trusted transport capability;
only its final byte length is lent when pooling is active. Direct mode
does not submit a command length.

`PJLWR001` returns status, payload length, transport deadline seconds,
legacy route, and diagnostic. On success it carries the original compact
JSON, plus one newline for system jobctl only. It does not translate a
refused native request into a legacy one. System read keeps the original
caller limit (default 16384); operator read clamps it at 16384. Both keep
the full unsigned offsets. Unpooled operator records without a digest
encode JSON null; the pooled route refuses those records. Pooled requests
enforce both the original raw-field 64 KiB check and the exact
command-plus-serialized-input 64 KiB check, in that order. The codec reads
no environment variables and neither chooses nor executes a program.

### Native release admission

`PJNAQ001` continues a frozen `PJBNP001` projection from the configured
host, not one constructed from caller fields. The header carries mode
(0 admit, 1 prepare), phase, projection size, child-result size, and zero.
The full projection and the last child result follow. The first phase is 0
with no child. An unknown configured name is not the legacy state; reject
it before admission. An explicitly legacy profile returns no native
capability in admit mode and cannot enter native preparation.

`PJNAR001` returns action, role ordinal, payload length, diagnostic, and
zero. Actions are 0 legacy, 1 query the installed release capability,
2 read a role pin, 3 capture a sealed role, 4 admitted, and 5 refusal.
Role ordinals use the exact configuration order. A capture request carries
the 64 expected SHA characters; a refusal carries its original text.

The child frame `PJNRR001` carries status (0 success or 1 refusal), the
requested action and role, and payload size. Successful release capability
is a boolean u64; a successful pin is exactly 64 lowercase SHA characters;
a successful capture carries no bytes. A failed pin or capture forwards
its original UTF-8 error. The coordinator keeps the actual sealed image or
immutable cached span on the capture side, not in the private result frame.
It must pair each result with the preceding request, and increment the
phase only for that result: release in phase 1, all five pins in phases
2–6, then all five captures in phases 7–11 for preparation only.

Linux and all configured role paths and pins are validated before touching
the release. A bad unused role refuses just like a bad observation role;
even the last pin is compared before any capture. A refusal is terminal,
not permission to fall back. Status initially admits before preflight,
then runs preparation anew inside each original absolute snapshot
deadline. This leaf owns the policy and ordered effects, not the mechanism
for locating the installed release, reading sealed descriptors, or
driving the transport.

### Process-owned sealed role cache

`PJSCQ001` carries action (1 release query, 2 pin query, 3 capture), role,
admitted release protocol and nonzero process release epoch (both zero if
uninstalled), inventory presence bits, installed pin and configured pin.
The two pin fields are fixed 64-byte spans; absent pins are zero-filled.
The startup owner supplies the installed side and the already sealed role
descriptor, never a path from the tool request. Ordinals 0–4 match native
release admission; 5–7 are prepare, receipt and supervisor. Query responses
never read a descriptor. The result is the same `PJNRR001` consumed by
admission; it exposes neither a descriptor nor bytes. A configured pin
mismatch is returned before reading a cached role or descriptor.

The private `PJSCX001` effect frame at workspace offset 256 holds sequence,
operation, span offset, span length, argument, release epoch and role. The
mechanical Linux bridge changes it to `PJSCA001` with raw result/extra words;
it cannot repeat an already acknowledged effect. HIA binds the receipt to
the pending frame, requires all four seals including `F_SEAL_WRITE`, checks
the exact original 1/2/4 MiB role extent, retries only interrupted reads,
finishes partial reads at the exact offset, and compares all 32 digest bytes
from the retained native SHA-256 image. Only then does it accept the kernel
read-only protection verdict for the cache. The bridge only moves spans and
issues syscalls or calls the two HIA children. It never closes the borrowed
installed descriptor, reopens a mutable path, or picks an artifact by name.

The process owner must serialize each role's capture state and allocate the
page-aligned stable workspace (8192 header/scratch bytes plus the role
limit). It may lend the data extent starting at 8192 only after phase 7
has returned capture success. The role allocation remains live for any
queued consumers and is not relocated or reused by another release epoch.
A caller dropping interest does not reset an in-flight role effect or let
a stale receipt authorize the next role. No transport or audit effect is
owned by this cache, and an incomplete capture does not authorize either.
The startup manifest installer and integration into the process transport
pump are still separate; the public route does not call this owner yet.

Regenerate via `author_observation_capture.py` and build it alongside the
exact declared compiler's SHA source, original errno leaf and native
admission. `qualify_capture.py` passes real sealed descriptors through the
mechanical bridge and checks complete bytes/errors against original Rust
capture functions, with explicit receipt fault controls and distinct
real-admission refusals. It does not install a release in the public runtime.

### Native observation envelope

`PJNEQ001` contains seven little-endian words after the magic: pooled flag,
installed entry path length, sealed observation image length, control length,
and three zeros. The appended spans are the 64 lowercase SHA-256 characters
of the borrowed observation image, the already-admitted executable path, and
the exact `HIAJOBQ1` control. This is a private ABI between trusted owners;
the caller must bind the release, configuration, path, pin and sealed image
before constructing it. It is not release admission or a path resolver.

An admitted `PJNER001` response contains status zero, quoted command length,
header length 96, original control length, and diagnostic zero. The body is
the exact `HIAJEX01` header (role 2) followed by the quoted command bytes.
The next owner presents three ordered spans to the existing transport: the
96-byte header, borrowed sealed image, and the unchanged `HIAJOBQ1` control.
Neither the borrowed image nor the control is copied into this response. The
absolute deadline spans admission, queuing and remote capture; this leaf does
not open, spawn, wait for or cancel a transport.

The old 64-byte through 4 MiB image bound applies to both routes. In pooled
mode, only the quoted command, 96-byte header and control count toward the
original 64 KiB queue limit; the shared image does not. Failure status 1
returns the original diagnostic text and no header or command. Invalid and
short private frames return `0xffffffff` and `0xfffffffe`, respectively,
without publishing a partial result. Native failure cannot reach a legacy
codec. Keep the original status order at the integration boundary: admit
the entire installed native profile before preflight; prepare/recheck the
same bundle under each snapshot's absolute deadline before handing the
envelope to the transport. In pooled status, the optional legacy digest
refusal precedes preflight but follows the initial native admission check.

`author_observation_native_wire.py` regenerates the source and composition
from the pinned original Rust and existing HIA primitives. The locked Rust
comparison in `qualify_native_wire.py` covers the original preparation,
quoting, pooled limits, and full header/wire against the HIA result. It also
passes native read and status through freshly packed Hepta entry/observation
ELFs in a private local fixture and compares the actual observer bytes with
direct invocation. It does not install a controller or claim end-to-end SSH.
The native admission driver `qualify_admission.py` differentially executes
the pinned Rust configuration validator, original `admit`, and the real
`prepare` prefix up to payload selection. Its separate local memfd fixtures
verify capture ordering and refusal when the final role is unsealed; they
do not stand in for an installed release owner.

Run `author_observation_params.py --runtime RUNTIME --typed-reference REFERENCE
--hepta HEPTA --output OUT` with the SHA-pinned typed parser sources from the
process-list handoff. The inverse check restores that entire original HIA
parser byte-for-byte. `qualify_raw_params.py` uses a complete fresh current
compiler admission for the new parser and binding and the original parser,
record projection and legacy codec. It compares typed bytes and the resulting
direct/pooled legacy wire against the original implementations without
registering the observation routes.

Run `author_observation_preflight.py` to generate the continuation and
import receipt, then compile it and its current children with the declared
compiler. `qualify_preflight.py` exercises the actual canonicalizer,
parameter and binding images, native configuration arena and host
projection, native directory creation, and physical native record I/O.
The configuration-operation adapter is still a fixture. Generate the
directory child with `author_observation_directory.py` and use
`qualify_directory.py` to compare the actual native directory effects
and error text with Rust 1.95's original `create_dir_all`.

## Reproduction

Run `author_observation_binding.py --runtime RUNTIME --hepta HEPTA --output OUT`
against the pinned Runtime PR #389 reference and Hepta F863. Compare both
generated files under `OUT` with their checked-in versions in `staged/`.
The staged sources are authoring inputs, not members of the installed native
source contract. Move them into the production source domain only alongside
registration and a new complete materialization. The author pins
the complete reference files and inversely checks the imported HIA functions.
Build the generated binding, original typed params and original record
projection with the complete F863 cold admission, then run
`tests/hia_native/public_process_observation/qualify_binding.py` with that
construction receipt and the pinned F863 qualification-only carrier shared
with process-list. Generate the configuration projection with
`author_observation_profile.py`, build it alongside the unchanged
`config_json_span_native_jobs` HIA parser, and run `qualify_profile.py`.
The latter compares complete profile bytes from actual native parser
arenas; it does not perform an installed configuration-owner startup.
The production loader is unchanged.

Run `author_observation_completion.py` with the same argument names to
reproduce the completion owner and its import receipt. Build that exact
source plus the original `serde_json_span` and `public_service_pretty` with
fresh F863 admission and run `qualify_completion.py`. It extracts the
unchanged original Rust event and result functions with their locked
serde_json features, using a fixed clock and explicit settled verdicts for
deterministic byte comparison. This qualifies the codecs and retention
decision only. Reproduce the exact intent-guarded owner and pump with
`authoring/jobs_audit_intent/author_outer.py`. Pass that output as
`--audit-intent` to `author_observation_append.py` and build the canonical,
SHA, namespace and errno images alongside the new owner with fresh F863
admission. For `qualify_append.py`, assemble the exact intent-guarded pump
with `scripts/jobs_audit_build_pump.py`. The fixture exercises real file ownership,
locking and append barriers; the separately traced `--sync-failure` case
requires first-`fdatasync` EIO injection. A fresh fixture context is not an
installed controller restart. Neither test qualifies the public cancellation
schedule or activates paired audit-intent/stream rollouts.

Run `author_observation_terminal.py` with the same arguments for the
terminal leaf and composition receipt. Qualify it with `qualify_terminal.py`
using the four freshly constructed F863 images (terminal, original
`serde_json_span`, original `worker_prepare` and original
`job_terminal_receipt`) and the existing locked qualification carrier.
The driver also needs the original physical status responses from the
running owner, before witness publication and after publication in the next
process. It compares result/error bytes and the exact classifier requests
against the extracted Rust functions using the same native child images;
it does not install a new public gateway.

Generate the lifecycle leaf with `author_observation_lifecycle.py`. Build
it and fresh copies of `serde_json_span` and `worker_prepare` under the
same F863 admission, then run `qualify_lifecycle.py`. The comparison
executes the exact original Rust controller functions against the same
native worker and compares complete request frames and results, including
owner and incarnation failures, unknown/awaiting-witness states, and live
and exited projection cases. The detached passthrough frame comes from the
physical observer fixture; the systemd snapshots exercise classification,
not a newly installed systemd owner.

Generate the scheduling leaf with `author_observation_schedule.py`. Build
it and fresh `serde_json_span` and `worker_prepare` images under the same
F863 admission, then run `qualify_schedule.py`. It exercises the original
Rust scheduling, timing, transport-request and poll helpers using a
controlled clock and the same real native worker. It verifies ordered
preflight/snapshot/projection/sleep events, exact classifier requests,
legacy and native deadlines, refusal and lost/unknown output. This does
not qualify public cancellation, an SSH connection, or restart.

Generate the legacy control codec with `author_observation_legacy_wire.py`.
Rebuild its exact HIA source under the same strict compiler admission and
run `qualify_legacy_wire.py`. It compares literal output bytes, deadlines
and refusal text, and exercises the 64 KiB field and command-plus-input
thresholds, nullable bindings, escape expansion and uint64 offsets. The
fixture never launches the legacy program.

`qualify_owned_delivery.py` joins the schedule, original native observer,
both projections, completion codec and actual append pump. It takes three
real observer snapshots in separate processes (running, before the witness,
and succeeded), with the original poll delay and per-observation deadline.
A fixture requester sends the frozen event over a private Unix socket and
exits by SIGTERM while the separate append owner is waiting. Ordinary
runs cover both pending tokens; the separate `--sync-failure` run uses
first-`fdatasync` EIO injection as above. The surviving owner resumes the
same token, never resubmits the event, and a fresh pump appends only a new
event after inspecting the original bytes. This is a private physical
fixture, not an installed gateway cancellation or production restart.

These leaf qualifications do not establish installed configuration
startup, trusted remote lifecycle projection, whole-service installation
or public activation. The remote owner's original read/status
scripts are separate: passing them does not establish that a native public
route is installed or that legacy readers can be removed.

### Installed controller role file custody

`staged/public_process_controller_role_file_v1.hepta` owns one private startup
role transaction. The caller still chooses the canonical absolute release
directory and resolves the role's **fixed name** in the pinned manifest before
it borrows that path to the syscall bridge. This is not a client-callable
filesystem API or a complete release installer. Manifest decoding, total role
inventory checks, terminal-artifact assembly and atomic all-role installation
are composed by the process-owned startup transaction described below.

The immutable `HCRFQ001` request is four little-endian words (magic, ordinal,
pin byte count, embedded catalog byte count), followed by the pin string and,
only for ordinal 1, the original runtime's embedded catalog bytes. Ordinals
0 and 1 identify the manifest and catalog; 2 through 19 identify executables
in the original startup order, with the role names and exact caps recorded by
the author. The trusted caller must keep the same request and borrowed
NUL-terminated path for the entire transaction. The path is consumed by
`openat` only. The code does not admit a path from a wire body, and the
catalog bytes come from the installed runtime, not the request or role file.

HIA chooses the original open flags, performs the mode/UID/metadata size
checks, runs the read loop through EOF or the original cap plus one, and
rejects a length change before hashing. It compares the full digest against
the pin, compares the catalog byte for byte (including its unaligned tail),
and accepts only the original ELF64 little-endian x86-64 ET_EXEC prefix for
executables. Only then does it allocate an executable memfd, write all bytes,
select the original mode and seals, and rewind. The bridge implements raw
syscalls and the fixed ABI of the pinned HIA SHA-256 leaf; it does not select
a role, interpret errno, or publish a descriptor.

The private workspace is initially zero and is allocated once before any
effect (`8192 + role cap + 8`, with the extra bytes for bounded unaligned
reads). `HCRFX001` actions at offset 256 carry, in order, a sequence number,
effect ordinal, FD, workspace offset, count and effect argument. Offset 64 in
the action contains the raw result and offsets 72/80 carry raw stat mode/UID
and extent. The bridge changes the magic to `HCRFA001`; the HIA machine then
resumes that action. The caller owns the transaction until terminal return:
it cannot abandon a pending action. Startup must close any previously
accepted role descriptors if a later role fails. Canceling a client call
cannot cancel this startup transaction.

The five-word `HCRFR001` result contains magic, disposition, errno, FD and
extent. Disposition 0 transfers an owned FD exactly once after rewind or
returns FD `UINT64_MAX` with borrowed data at workspace offset 8192 (manifest
and catalog). A nonzero disposition never transfers an FD or data. The
dispositions are: 1 open (attach the original path context), 2 metadata errno,
3 invalid custody or extent, 4 read errno, 5 changed length, 6 wrong manifest
or role identity, 7 different catalog bytes, 8 invalid executable, 9 memfd
errno, 10 write errno, 11 mode errno, 12 seal errno, 13 rewind errno, and
14 zero write. Retained raw errno is zero for policy refusals and nonzero for
syscall errors. Failed partial image assembly closes the descriptor before
reporting the original failure; Drop-style input close errors do not change
the result. The terminal frame is single-delivery so replay cannot hand out
the same owned FD twice.

Regenerate with `author_controller_role_file.py`; it checks the referenced
Rust `Release::load`, original `sealed` and exact embedded catalog. The
private test extracts and builds the original, compares real files and
seals, and executes a sealed fixture through the FD. These are startup
component results, not public `process_read` / `process_status` qualification.

### Typed controller manifest and ordered release plan

After ordinal 0 succeeds, the private
`staged/public_process_controller_manifest_v1.hepta` accepts the original
manifest JSON in a retained `HRCFGJ01` operation-2 frame with schema 111 and
no default path. This is the typed two-field Serde struct, not generic JSON
Value: duplicate and unknown struct fields are refused, while duplicate
keys inside `files: BTreeMap<String, String>` keep the last decoded value.
The extension adds only that struct to the existing typed HIA parser and
preserves the inverse of the complete original parser. It returns an owned
`HRCFGA01` arena. On typed rejection, startup passes the same already-admitted
raw bytes to the dedicated HIA Manifest diagnostic owner; it does not reread
the manifest pathname.

The planner accepts `HCMAQ001` followed by that immutable arena. It owns the
exact v1–v26 schema match, legacy versus numbered supervisor protocol, and
inventory cardinality before any executable read. Its `HCMAR001` reply is
six words: magic, disposition (0 planned, 1 invalid schema, 2 invalid role
count), manifest version, supervisor protocol (0 for versions 1–5), flags,
and role count. Flag bits 0 through 3 denote witness, lifecycle owner,
terminal artifact publisher, and native job transport. A successful reply
contains one three-word row per role in original load order: fixed ordinal,
relative arena pin offset, and pin byte count. Offset 0 means the expected
role is missing; a present empty pin has a nonzero offset. The startup
owner must stop at the first missing row or failed file action in order;
it cannot reject a later missing name before an earlier original read or
pin failure. The planner neither reads a role nor authorizes a release.

Use `author_controller_manifest.py` to regenerate the source and its inverse
receipt. Differential tests call the original `Release::load` for all schema
versions and exercise typed duplicates, map keys, sequence form, manifest
extent, and earlier-role error precedence. The private planner and role
file machine are joined by the startup owner below, which binds the exact
canonical directory and publishes terminal artifacts and all descriptors
atomically. Their live public transport integration is a separate step.

### Process-owned controller startup transaction

The private `public_process_controller_startup_v1.hepta` composes the typed
manifest, ordered plan and per-file HIA machines. Its input is `HCSRQ001`,
then three little-endian lengths (raw manifest path, manifest pin, and
embedded catalog), then those three spans. These spans originate in the
trusted process startup, not a tool request. The process owns the unchanging
input, zeroed workspace and in-flight transaction until terminal delivery.

The owner checks the original ordered environment selectors (an empty value
still counts), extracts the manifest parent and compares that parent to the
resolved path componentwise. The original raw manifest path is passed to the
first file open, and accepted parents are used with only fixed role names.
Files and pins are processed in original order, including earlier I/O errors
before a later missing file. For v6 onward it serializes the exact terminal
artifact object with immutable lowercase hex and pins; v25 adds the supervisor
field. Successful sealed descriptors live in a private table until one
compare-and-exchange publishes the whole workspace. An occupied process cell
is tested only after the second release has been loaded, preserving the first
release and the priority of any earlier error. A failed transaction closes
its own descriptors once without touching any already installed ones.

`HCSRX001` effects at workspace offset 256 contain sequence, phase, ordinal,
input offset/count, result offset/capacity and two phase arguments. The same
effect is completed with `HCSRA001`, code at offset 80 and output byte count
at 88. Phases 1/2/6/7 use the mechanical presence, canonicalization, close
and atomic pointer bridge. Its getenv/realpath/errno functions are narrow
host callbacks in the private Linux qualification. Phases 3/4/5 call the
native role, typed manifest and plan children and return their exact frames.
Phase 8 invokes the dedicated HIA Manifest diagnostic on those same verified
bytes after a typed refusal. It validates the full diagnostic frame before
publishing the exact original Serde display text. The role adapter additionally supplies the admitted raw payload from the
role's workspace and transfers the sealed FD; exceptional adapter failures
must not silently abandon an owned descriptor. The publish action receives
the owned descriptor table at offset 512 (20 rows of FD, extent, 64-byte pin),
catalog at 512 KiB and optional terminal JSON at 15 MiB. A published workspace
remains process-owned and is never reused for a second startup.

The Linux LP64 carrier in `controller_startup_carrier.c` supplies those
effects without a Python or Rust dispatcher. It bounds-checks workspace
windows against guarded mappings, transfers descriptors only after a complete
role reply, and closes untransferred descriptors if the machine/effect ABI
breaks. Publication moves the mapping to the process; its caller retains it
until there can be no readers. The private carrier proof uses the compiled
HIA children and two real threads competing for the same process cell.
It does not register a public tool or replace production startup.

The `HCSRR001` reply carries error stage, ordinal, role-error detail, errno,
or (on success) manifest version, supervisor protocol, flags, terminal byte
count and executable count. Error stages 1–10 are environment conflict,
missing parent, noncanonical/nonabsolute, canonicalization errno, role-file
error, typed refusal, unsupported schema, wrong inventory count, missing role
and already installed. Stage 11 is a broken private effect contract, never
a fallback read. A stage-6 result appends its exact diagnostic after the
80-byte header and records that text length in header offset 64; its
executable count remains zero. Other failures and success remain 80 bytes.
Workspace growth precedes effects. A direct call to the HIA owner with a
short output retains the same completed diagnostic and leaves that output
wholly unchanged. Resuming the retained owner with a larger output does not
rerun a child or reopen the pathname. The single-call C startup carrier instead
rolls back and unmaps an unpublished transaction on SHORT; it does not expose
that continuation for retry. Its public startup caller must supply the full
131152-byte diagnostic result capacity. A terminal HIA reply is delivered once. The tests compare with stock `install` / `Release::load`
using real paths, subprocesses, memfds and a release cell, including exact
Serde diagnostic text. A short-output control changes the physical manifest
before resuming and still receives the original captured-byte diagnostic.
Whole production startup and public read/status dispatch remain outside this
private graph.

Regenerate startup with `author_controller_startup.py`. The tracked
`tests/hia_native/public_process_observation/build_controller_startup.py`
constructs all five children (startup, role file, typed manifest, typed
diagnostic and SHA-256) with the declared current compiler and complete cold
receipt. Run `qualify_controller_startup.py` against that fresh build, then
`qualify_startup_carrier.py` using the first suite's original Rust oracle.
The original 27 successful schema/extent cases, 79 rejection/path cases and
three repeated/rollback cases remain; the carrier adds typed-diagnostic and
unchanged short-output controls to its real concurrent-publication cases.
No production source-contract member or public selector is added here.

### Actual installed release to observation admission and capture

`staged/public_process_controller_release_v1.hepta` projects the successful
startup publication into the existing HIA native-job capture protocol.
`controller_release_carrier.c` acquire-loads the real process cell and copies
only immutable startup windows: bytes 0–7 (state tag), 88–127 (flags, supervisor
protocol, manifest version, role count and terminal extent), and 512–2111
(the twenty descriptor/extent/pin rows). It does not read the mutable phase
at byte 8. These fields and all sealed descriptors are complete before the
startup compare-and-exchange, so an observation may see either no installed
release or the complete published release.

The HIA projector derives the eight capture-role ordinals from the exact
startup and capture composition receipts. In order they map to startup rows
15, 16, 17, 18, 19, 11, 12 and 14. It emits the existing `PJSCQ001` frame and
the descriptor loan selected from that actual table. The carrier's query API
accepts an action, role and configured expected pin; it has no parameters for
an installed protocol, installed pin, descriptor or epoch. The opaque epoch
comes from the acquire-loaded publication identity. Neither startup paths
nor environment selectors are consulted while capturing an installed role.

The absence of a release remains distinct from an installed v1–v5 release.
Those versions deliberately publish supervisor protocol zero, but the capture
protocol reserves zero for no installed release. The projector therefore
carries the admitted manifest version into that field. Old installed versions
retain the original “requires a complete v26” refusal; only an empty cell
reports “requires an installed HIA controller release.” Version 26 obtains
the actual installed role pins and seal-protected descriptor loans.

The fixed private `HCRLQ001` request is 1760 bytes: magic, action, role,
opaque epoch, snapshot count, zero reserved word, 64 expected-pin bytes, then
the 1648-byte immutable snapshot above. An empty cell has epoch/count zero
and an all-zero snapshot. Actions 1 and 2 have an all-zero expected pin;
action 1 uses role zero. A valid `HCRLR001` result is 192 bytes: magic,
borrowed descriptor (or `UINT64_MAX`), then the complete 176-byte capture
request. Invalid frames and output capacity below 192 preserve the entire
output. This private snapshot format is not a public authority claim.

The C carrier retains one guarded, page-aligned HIA capture workspace per
role. Each role has a mechanical mutex so simultaneous first observations
cannot race over the same HIA continuation or publish different byte
allocations. The existing HIA capture owner still decides seal requirements,
extent limits, reads and EINTR handling, SHA-256 equality, read-only publication
and cache identity. A successful query returns a borrowed immutable view of
that role's one cache allocation. Queries and queued consumers retain the
process-owned cache; cache destruction and installed-release retirement require
all readers to have finished and occur only at shutdown in the intended
production lifetime. The qualification explicitly joins readers before freeing
its isolated fixtures.

Add `--with-release-capture` to `build_controller_startup.py` to construct all
nine native children under the complete current compiler admission. Then run:

```sh
python3 tests/hia_native/public_process_observation/qualify_controller_release.py \
  --runtime "$RUNTIME" --build "$BUILD" --output "$QUALIFICATION"
```

The suite extracts the pinned original `Release::load`, `install`,
`native_job_artifact`, pin queries and admission/preparation prefix into a
persistent Rust oracle with the production locked dependencies and features.
Both implementations perform real installation before each comparison.
It covers no release and installed v1, v5, v6, v25 and v26; all eight role
pins and captured byte identities; complete native preparation through all
five required roles; the final configured-pin refusal before any capture;
configuration/platform precedence; and unchanged-output shortages before I/O.
Every role has a different ELF identity. Replacing all role paths after both
installations still yields the original sealed bytes. Twelve simultaneous
first requests return the same read-only allocation with one physical capture
chain. Separate malformed private-frame controls verify full-output
preservation. The suite also checks that no descriptors leak.

This closes the installed-cell-to-admission/capture gap. The public read/status
gateway still needs to compose its installed configuration, transport,
observation schedule, ownership and audit completion. This receipt does not
register a selector or authorize deletion of the existing public readers.

### Owned native observation preparation

`staged/public_process_observation_prepare_v1.hepta` now joins native
admission, the actual installed-release capture owner and the native envelope
codec into one request-owned continuation. Its immutable `PJNPQ001` input
contains the pooled-mode flag, profile byte count, bound-payload byte count,
one zero reserved word, then the `PJBNP001` configuration profile and
`HIAJOBQ1` payload. These are already selected by the upstream configuration
and reference-binding owners; public JSON cannot supply a release identity.

The HIA machine first runs the original admission in prepare mode. It queries
the installed version, checks all five configured pins, and captures all five
roles in original order. Each capture returns its real immutable view through
the private installed-cell carrier. Only after the whole bundle succeeds does
HIA select the observation role and call the native wire codec using that
view's actual extent and the pin already checked against the installed owner.
The image bytes remain in the one process-owned, read-only capture mapping.
No caller-provided image or image extent can replace them.

The private `PJNPX001` / `PJNPA001` effect frame at workspace offset 256
has twelve words: magic, sequence, child ordinal, input offset/count, output
offset/capacity, zero reserved word, returned code/count, borrowed image
extent and epoch. Child 1 is admission, child 2 is installed-release capture
and child 3 is the wire codec. The two loan fields must be zero except for a
successful image capture. The release-query input is `PJNCQ001`, action,
role and 64 expected-pin bytes; it contains no installed state. HIA validates
every sequence, child result and loan before proceeding. A normal native
preparation performs twelve admission calls, eleven installed queries and one
wire call.

The `PJNPR001` result has a 64-byte header: magic, disposition, command
bytes, envelope bytes, payload bytes, image bytes, opaque epoch and image
role. Success appends command, the 96-byte `HIAJEX01` header, and the bound
payload; image role is 2. The separate borrowed view provides the middle
image span when transport writes header, image, payload. A failure has
disposition 1, records the exact original error length in the payload field,
zeros the other fields and appends only that text. Thus the image does not
inflate the original 65536-byte command-plus-control budget. UTF-8 byte counts
and shell-quote expansion still come from the retained HIA wire codec.

`observation_prepare_carrier.c` dispatches those exact child frames and
loans the selected cache view. It does not choose a role, parse configuration,
form an envelope or decide admission order. Each call owns its guarded request
workspace. SHORT or INVALID preserves the caller's entire output; a C call
then drops that request workspace while successful shared image-cache entries
remain process-owned. Direct HIA callers can retain the same continuation and
deliver its completed output into a larger buffer without repeating a child.
A delivered HIA continuation refuses replay.

Build with `build_controller_startup.py --with-native-observers` to produce
the seventeen freshly compiled images and then execute the original HIA
`job_entry_packer` and `job_observation_packer`. The entry packer receives
fresh `job_entry` and `sha256_stream` images; the observation packer
receives fresh `job_observation` and `job_observation_json` images.
Their resulting native ELFs are byte-identical to the retained physical
component identities. The constructor records their source images, exact
packer input hashes and complete compiler admission.

`qualify_observation_prepare.py` compares the whole assembled request with
the original installed `Release::load` / `install` /
`native_jobs::prepare` / `NativeJobInput::wire` using the production
dependency locks and features. Its fixtures replace controller role paths
after both real installations, exercise command/control boundaries and late
configuration errors, and preserve both kinds of SHORT behavior above.
Four physical requests execute the freshly packed entry and observation
owners with an empty PATH: read and immediate status in each envelope mode.
The exact remote-observer bytes and exit status match direct execution of
the same fresh owner. The other required capture roles use pinned physical
component ELFs; their presence does not certify the older build's whole
release.

The enclosing public transport must retain its original absolute deadline
across preparation and subsequent writes. This carrier never creates or
resets that deadline. These physical entry executions qualify the prepared
native bytes, not an installed public SSH connection, observation queue,
status poll loop or cancellation lifetime. Those owners must be connected
before public read/status registration.
