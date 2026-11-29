# Owned complete-checkpoint roundtrip

This separate closed research profile consumes only an actual completed same-owner
native compiler attempt. A source admission receipt, a caller-selected SHA, or the
four-tensor proposal envelope cannot authorize it. The compiler's existing route
still grants no general model-write permission.

## Fixed request

Use `profile: shared_cosine_cremad96x256_checkpoint_roundtrip_v1` on
`rea_model_session_weight`. The only operations are:

- `shared_cosine_checkpoint_prepare`: `source` contains the retained two-tensor
  `session_id`, full `capsule_sha256`, and `compiler_attempt_id`.
- `shared_cosine_checkpoint_roundtrip`: the same source and both the exact
  `expected_journal_id` and `expected_plan_sha256` from prepare.
- `shared_cosine_checkpoint_recover`: only the original `journal_id` and
  `expected_plan_sha256`. It requires the real original owner and current policy.
  The old source session, workspace wrapper, compiler process and executable
  are not opened by recovery.

There is no caller path, candidate, tensor offset, owner, executable, quality
decision, method version or activation token. Complete proposal bytes enter via
a private Rust capability after original-source, claim, completion, worker-frame,
output, exact-radius and owner/policy checks. Preparation has no publication.

## Byte proof and inverse

Only the three complete historical original PT hashes are allowed. Their
3,286,207-byte container has one fixed 98,304-byte `out.1.weight` storage:
physical F32[256,96], logical W[96,256], offset 2,493,568. The reused #198 byte
core transposes the selected actual F32 head and updates only applicable ZIP
local, central and descriptor CRC fields. Every other byte is identical.
The new core from #203 is a byte primitive, not authentication or authorization;
Runtime authenticates the full parent and verifies the exact represented-F32
`25 sum(delta^2) <= sum(parent^2)` independently before calling it.

The saved plan is read privately before its owner binding can be inspected; no
candidate artifact is opened and no old path/result is returned to another owner.
The saved plan and each artifact manifest contain compact original/candidate
storage hex, complete parent/candidate SHA, fixed graph, original compiler
claim/completion/evidence/ELF commitments and real owner/current policy. They fit
the unchanged 512 KiB manifest bound. Candidate and inverse use separate
`wc1_` identities, each with exactly `manifest.json` and `model.pt`.
Generic readers reject this private schema. The generic 1024-element editor and
1 MiB request limits remain unchanged.

The fixed inverse needs only the saved plan and retained complete candidate.
It reconstructs the original storage and CRCs, authenticates the resulting
complete original PT hash again, reapplies the admitted transformation and
requires equality with the complete candidate. Protected-byte or compact-inverse
tampering fails. No pickle executes.

## Ownership and uncertainty

This path reuses the existing cohort's effect admission, retained task, shared
store lock, 8 GiB / 128-directory quota, private 0600 files, private 0700
directories, create-only journals, fsync and NOREPLACE directory publication.
It checks room for both artifacts, then durably writes and verifies the private
inverse stage before any candidate publication. That complete two-file stage
occupies the existing shared byte/count quota, including across process death.
Recovery independently reconstructs the original from the retained candidate and
compact inverse, compares it with the reserved stage, then renames the stage
without requiring new store capacity. The reserved copy is an owned artifact;
no old workspace source or session snapshot is required.
The original journal and seal precede candidate publication. A lost publication
acknowledgement is reconciled from actual retained bytes before inverse.
Dropping the RPC does not abort its owner or compensation.

An uncertain roundtrip cannot publish another candidate. Explicit recovery may
finish only its original inverse and does not run a compiler or model. Unknown
or corrupted byte evidence never becomes a quality pass. Repeated recovery
revalidates actual bytes and reuses the first immutable completed receipt,
including any original publication-ack diagnostics. Another owner receives
a uniform refusal before any old artifact or result is returned. A new stdio
connection normally has a new owner; cross-process recovery requires an already
supported verified owner continuity mechanism, not a caller-supplied string.

The retained inverse is not gated on remaining forward time or source-session
revocation. Publication filesystem operations are not a hard real-time deadline;
the original 420-second RPC cutoff does not release an unfinished owner's fence.
I/O failure or corruption can leave an explicit inverse-required state. No
background autonomous recovery or denial-resistant same-UID attacker guarantee
is claimed.

## Verification status and limits

The byte core passed seven native controls at #203 source
6bf3510ec8b193ed7873c99732042b7695bba3e0; #198 separately qualified real three-parent
complete containers and independent PyTorch state loading. Those results do not
substitute for this new Runtime route. A focused source gate compiles both
feature modes, exercises real filesystem refusal/quotas and actual MCP ownership,
and separately enables a pinned historical-parent pure inverse control. That
control fabricates no successful compiler execution and cannot authorize any MCP
publication. A separate native filesystem lifecycle control uses a clearly marked
private journal fixture: actual SIGKILL after publication, an observed real effect
fence, removal of the old source, all 128 artifact slots occupied, a foreign owner
refusal, source-free inverse, injected lost inverse acknowledgement and an exactly
identical repeated recovery receipt. That fixture exercises the existing store and
inverse; it does not authenticate a compiler or a network/MCP caller.

A real server-completed proposal → full PT publication → mandatory inverse MCP
qualification is a separate pending gate. All quality, framework-load-at-runtime,
encoder-execution, live-pointer, optimizer-migration and production-activation
flags remain false. New checkpoint operations add zero compiler executions,
gradients, model or encoder forwards, optimizer updates or training. If a new
qualification runner must create its own original owned proposal, that additional
one-parent compiler cost must be declared separately.

The transform source hash covers the isolated byte-core source, not the complete
ELF or dynamic-library closure. Full model semantics are not inferred from the
opaque protected pickle bytes.
