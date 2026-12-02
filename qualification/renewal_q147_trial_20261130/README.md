# Fixed Renewal Q147 research trial

This change adds a separate, closed research artifact profile to the existing
owner-bound REA session route. It does not add a compiler, evaluate a model,
activate a live pointer, or convert a submitted proposal into a verified Plan.
The source-to-native-Plan connection remains a separate unimplemented boundary.

## Source and permitted transformation

The caller supplies an existing retained safetensors session and the complete
capsule SHA. The capsule has exactly four tensors:

| Name | Type | Meaning |
| --- | --- | --- |
| original_protocol_json | U8 vector | The existing fixed complete original protocol |
| checkpoint_gz | U8 vector | One of the five pinned complete original Renewal model gzip files |
| selected_graph_gz | U8 vector | That parent's original GEN-list index 0 graph |
| candidate_q147 | F64[3,49] | Exactly 1176 little-endian proposed parameter bytes |

The existing original-source authenticator runs before the new byte transform.
No source pathname, executable, owner identity, H matrix, score, action, quality
claim, or Plan is accepted through this wire. The generic 1 MiB request and
1024-element editor caps are unchanged.

Only the first three rows of network.w2 and the first three network.b2
entries may change. Their logical order is each row's 48 weights followed by its
bias. The fourth row and bias, B49, are bitwise protected. A canonical JSON
projection masks only the 147 editable slots and binds every other represented
model field. This preserves represented semantics, not the original spelling or
compression of the candidate JSON. KEEP and the original inverse preserve the
entire original gzip byte-for-byte.

Every finite represented F64 number is an integer times 2^-1074. The half-radius
condition is checked as the integer inequality

    4 sum((candidate_integer - original_integer)^2) <= sum(original_integer^2).

No subtraction or square is first rounded to F64. A finite magnitude is below
2^2098; a difference is below 2^2099; 147 terms and multiplication by four are
below 2^4208. The 66 checked u64 limbs provide 4224 bits. Nonfinite values are
rejected before arithmetic; the model profile additionally retains the existing
finite parameter bound. The serialized candidate is decoded again and its 147
words must hash to the exact submitted bytes.

## Operations and ownership

The new profile is renewal_q147_unverified_research_trial_v1.

- renewal_q147_research_prepare authenticates the retained source and current
  owner/policy, builds the fixed candidate, and returns deterministic original
  journal and intent hashes. It creates no artifact or journal.
- renewal_q147_research_roundtrip requires those exact commitments and the
  original retained source. It always compensates the new research copy.
- renewal_q147_research_recover takes only the original journal and intent
  hashes. Current owner/policy must match before saved results are returned.
  It does not reopen the old source or session.

The private opaque OwnedResearchProposal authenticates source bytes and the
current owner. It has no Deserialize implementation. It cannot be consumed as
a compiler Plan, quality certificate, or model activation grant.

A future native bias-plan adapter would have to consume a server-created opaque
VerifiedPlan together with the same complete original model, exact original
196-word head, law/cohort identity, numerical profile, and owner binding. It
must verify those bindings itself and then reuse the byte/transaction core.
That adapter is not implemented or exposed by this change. No caller JSON
placeholder can stand in for that future capability.

## Publication and mandatory inverse

Publication reuses the existing effect admission, retained owner task, store
lock, directory quota, immutable journal records and exclusive rename. New
artifacts have the separate wr1_ prefix and cannot become generic patch grants.

Before a candidate publication intent, the full original gzip and its inverse
manifest are written, fsynced, read back and charged to the existing artifact
quota. A crash cannot let another owner consume the compensation slot. Cold
recovery renames the already-reserved original; it requests no extra capacity.

A candidate failure, lost acknowledgement or caller cancellation does not
discard the original inverse obligation. If the candidate becomes corrupt,
the independently authenticated reserved original can still be restored while
candidate validity remains false. If the original reservation cannot be
authenticated, the result is UNKNOWN_INVERSE_REQUIRED and no new candidate is
published. Explicit recovery never refreshes or replays a candidate.

The same retained task holds effect admission until compensation ends, even
after the response task is cancelled. SIGKILL requires explicit cold recovery.
This is not an autonomous restart service. Disk failure, missing reserved bytes
and hostile same-UID filesystem changes are not promised to be recoverable.
The current implementation requires private owned directories and the same
authenticated byte-transform implementation for replay.

An already-admitted retained task keeps its original compensation obligation;
its final inverse does not require reopening the old source. A fresh cold-recovery
request must still pass current authorization and match the original owner and
policy binding. This does not promise recovery after policy rotation or bypass a
new authorization decision.

## Evidence scope and qualification

Revision 2 of PROTOCOL.json fixes 18 public controls before its execution:

- Six exact-radius and whole-model byte controls, including subnormal/full-width
  boundaries, protected signed zero, unknown fields, CRC and complete original.
- Four wire, retained snapshot and actual in-memory MCP ownership controls.
  A manufactured four-member capsule must be refused at the original-source pin.
- Five real process controls: roundtrip, actual SIGKILL with source deletion and
  full quota, original/foreign owner and intent, acknowledgement-error replay,
  candidate corruption, missing inverse UNKNOWN, and response cancellation.
- Three compatibility controls, including the actual macro-generated MCP
  registry, for the existing closed profiles and the new ninth branch.

The process controls use a deterministic public manufactured model through a
test-only constructor. Production builds admit only the original five hashes.
This distinction is explicit in every byte receipt and in the evidence. The
tests do not authenticate a real original checkpoint, execute an installed
release, measure task quality, or prove hostile-filesystem security.

The first actual build at f7ef95983d19c0cd5c7cca2403c6f7d0bd4f46f6
passed formatting, all-feature Clippy, no-default checking and test compilation.
It ran all 17 original controls: 16 passed, including the real crash, cold
inverse, quota, corruption and cancellation cases. The MCP negative control
correctly refused a corrupted snapshot with `retained proposal capsule changed`,
but its assertion incorrectly required the literal `SHA`. The complete original
failed result, source receipt and log are retained under evidence/. Its actual
test children consumed 0.458569 CPU seconds and 0.589809411 summed wall seconds,
with zero original model calls. Revision 2 fixes only that assertion, adds the
real registry control, and imports the existing cohort-fixture flush correction;
the byte transform, arithmetic, ownership and recovery implementation are
unchanged. Revision 2 at b7b131c44140b3aabe21be95cae7fe01a8333ae6 has now passed all 18 controls in run 46351119122, job 141624637791. The actual test binary is b9fab90f624d44b7afbc7fae98cf02e6d0d332cf4c920bdf84f51250fe3c287d. Test children consumed 0.658328 CPU seconds and 0.781181031 summed wall seconds. The full source/result records and log are retained under evidence/ACTUAL_REVISION2*. The frozen protocol's submission-time pending status is historical; the separate result records the observed outcome. Full Runtime and release gates remain separate.

The focused CI builds the actual Runtime library, uses a separate process per
control, retains stdout/stderr and full source/binary identities, and reports
actual waited costs. Build cost and control execution cost remain separate.
A timeout retains its observed prefix and reports complete cost unknown.
Normal full Runtime gates are also required; a focused control result is not a
replacement for the all-feature/no-default-feature integration and release gates.

All receipts keep compiler_execution_authenticated,
native_verified_plan_consumed, numeric_parity_verified, quality_verified,
production_eligible and promotion false.

The earlier original five-parent strict numerical result remains 0/5.
The later fixed fit-11 single-state cause investigation is evidence for a
separate numerical change, not permission to relax that gate or qualify this
research transaction as a scientific improvement.

