# Domain gate invariants and scope

This is a conditional byte-protocol proof, not a verified-compiler theorem or a model-gain proof. The compiler, native wrapper, private owner, verified evidence decoder and stable single-writer namespace remain explicit assumptions.

## Fixed framing and prevalidation

All entry loads occur only after exact lengths 1024/2048/1024. Every offset is an aligned fixed value inside its buffer. The 24-binding loop ends at896; the controller occupies[896,1696); risk header[1696,1760); 12 interval pairs[1760,1952); current/previous receipt[1952,2016); trailing reserved[2016,2048). All state writes are after every refusal branch. Existing foreign-buffer wrapper must reject mutable aliases before entry; tests preserve its full u64 result.

The embedded old controller's complete800B state is validated, including17 bindings, allowed phase/mask/failure combinations, all gate receipts and edit/inverse receipts. A digest is an equality token, not authentication. The retained full controller transition history and original native job owner must be independently verified by the host.

State24 bindings are immutable after INSPECT. Every non-INSPECT event compares expected phase, sequence, generation, high_water, parent/candidate generation, epoch and revocation. The new receipt is nonzero, differs from its predecessor and links to the stored last receipt. This is a bounded chain consistency check, not a cryptographic signature.

## Signed interval gate

Each physical bound is encoded in Q32 units with signed64 two's complement. lower=floor(2^32*L), upper=ceil(2^32*U), performed exactly by the host on authenticated rational endpoints. No binary64 rounding is used to narrow an interval. Both endpoints must lie in[-2^55,2^55], and lower<=upper under signed comparison.

The first4 intervals bound the four group root mean deltas; next4 bound lower-tail-CVaR deltas; last4 bound ES0 deltas. A4-group equal-weight mean has the sign of the sum of4 group deltas, so no division or average-rounding is needed for the strict primary gate. All sums lie in[-2^57,2^57], far inside signed64. Adding their two's-complement u64 words gives the exact signed sum modulo2^64 with no signed range overflow. signed_less(a,b) is (a XOR2^63)<(b XOR2^63).

PASS iff every first8 lower bound is nonnegative, every last4 upper bound nonpositive and the sum of first4 lower bounds is strictlypositive. If any first8 upper bound is negative, any last4 lower bound positive, or sum of primary upper bounds<=0, the conjunction is mathematically false: FAIL. Otherwise UNRESOLVED. An old frozen-objective controller FAIL also forces FAIL, even if a second supplied positive summary exists.

These statements require the intervals to enclose the actual intended metrics. A gate cannot infer that fact from their numbers or hashes. The complete native192 original authority, input/actual-action binding, exact normalized fixed-law interpretation, fee/terminal atom conventions and mixture-before-quantile definition must be established by the host evidence verifier. True-law mismatch and generalization remain outside this theorem.

## Model generation and revocation

Let high_water be the model slot's durable monotone allocator. INSPECT receives it from the trusted registry together with the current generation/epoch/revocation; the caller cannot set this authority.

PLAN consumes high_water+1 for a candidate but keeps the parent active. ACCEPT requires PASS and complete old controller accepted-local state, then active=candidate and epoch+=1. ROLLBACK requires the exact old controller restored state after the native inverse and whole-file verification. It sets active=high_water+1 to a new identity for the original parent content, epoch+=1 and revocation+=1. This deliberately does not reuse an earlier parent handle.

REVOKE increases epoch and revocation and cannot be followed by ACCEPT. Cleanup from REVOKED is allowed only if a candidate generation was actually reserved and a complete restored controller state is available. A pre-plan revocation cannot be followed by a fictitious inverse. Every checked addition refuses MAX_U64 before any output write.

Induction from a valid state shows any successful transition preserves nonzero immutable bindings, the active artifact identity, all generation inequalities, and verdict/certificate consistency. RESTORED has active=high_water>reserved_candidate>old_parent. A valid REVOKED state is either pre-plan parent state with no candidate or a reserved candidate state with the parent/candidate active. If candidate is active, verdict must bePASS.

This does not mean concurrent writers are excluded by the kernel. Every writer and every handle use must honor the same durable model owner lock/epoch; discovery invalidation alone is insufficient. The model-store expected-state compare and durable intent precede native effects, and effect-owner admission must span actual submission.

## Failure and recovery boundary

Consider native ACCEPT returned but host dies before writing accepted-state. Reissuing ACCEPT or inverse without the original terminal return can duplicate an unknown effect. The kernel's pure function cannot resolve this.

Required recovery is: retain original request digest/native intent; fence use of the slot; observe the same original job; authenticate the original input/output and return; reconstruct the exact state only from those retained bytes; then authorize a distinct, already-planned inverse once. A missing receipt, ambiguous patch or unreaped owner remains RECONCILIATION_REQUIRED. Restored content is published only after physical words, whole canonical and original gzip agree and a fresh generation is durably committed. None of these crash/durable conditions is claimed proven by the48 synthetic tests.

No runtime production route, cache identifier or revocation watermark is changed by the proposed qualification. In particular, qualified old transaction and patch kernels do not turn this new source into a deployed HIA WSP service.

## Revision 2 validator correction

A REVOKED packet must bind active==parent to the parent artifact digest, or active==candidate to the candidate digest. Merely accepting either digest independently of active generation was insufficient for arbitrary input-state validation. Two malformed cross-pairings are now refused before output writes. Reachable valid paths and all risk inequalities are unchanged. INSPECT opens an already-prebound candidate transaction; it is not autonomous weight planning.

The ACCEPTED validator additionally requires candidate>parent. RESTORED requires active=high_water>candidate>parent>0. These preconditions prevent a supplied ACCEPTED state with parent=candidate from producing an invalid REVOKED successor. Two additional malformed-input cases cover the equal accepted generations and a restored parent above the candidate. The final revision has52 cases:17 state returns and35 refusals.

Coverage is deliberately limited to old-controller ROLLED_BACK sequence10/11. Early gate1/gate2 failure recovery sequences8/9 are not accepted by this bridge. Refusal is safe but leaves a usability/integration blocker. The fixture wire encoder's modulo-u64 packing does not certify original signed interval bounds or outward rounding; a real evidence resolver must validate those before framing.
