# HIA WSP domain gate v2 独立源码审查

**PASS_STATIC_REVISION2_BUILD_QUALIFICATION_PENDING。** 最终v2三处分支修正闭合四种已发现的malformed-state反例。14个源、13个协议内文件、carrier和三请求均逐字/bytes/SHA核对。52个不同fixture＝17个合法状态返回＋35个拒绝；尚未执行。本独审0H/AST/import/fixture构造/编译/FFI/模型/DP/solver，未动ref。

固定manifest `da13988d996eaf104d85fafb58bc68d6bdf7e143`；protocol `214db76bd9443fa92df354c5eea9ecdef1d35c6f929ca8836d4743a127bda985`。

## 已闭合修正

- REVOKED: active==parent requires parent artifact; active==candidate requires candidate artifact；2个固定拒绝例。
- ACCEPTED: active=candidate=high and candidate>parent>0；1个固定拒绝例。
- RESTORED: active=high>candidate>parent>0；1个固定拒绝例。

## scope

Fixed, candidate/evidence-prebound fit53 research namespace. Native integer/digest/state kernel only. No production registry or model-store mutation, no autonomous planner, no scientific metric recomputation.

## controller

Original 2767-byte validate_state mechanically translated by controller-relative loads and C_ constant renaming equals new 2998-byte validator exactly. New event's first17 immutable bindings match old controller; INSPECT uniquely permits old plan/candidate fields9..14 zero while new24 fields are already prebound. Phase/sequence checkpoints are1/1,2/2,4/4,6or8/8,7/9,10/10or11. Host must authenticate the complete old transition ledger; these equalities cannot authenticate arbitrary supplied bytes.

## signed_interval

For each of12 pairs -2^55<=lo<=hi<=2^55 follows from the three signed comparisons. Primary4 sums are in[-2^57,2^57], so u64 modular addition represents the exact signed total without signed64 overflow. XOR sign-bit orders two's-complement words correctly. PASS is sufficient for all8 nonnegative metrics, all4 ES0 nonpositive, and strictly positive aggregate; FAIL is sufficient for contradiction of one metric or primary upper-sum<=0; otherwise UNRESOLVED. True interval enclosure and outward rational-to-Q32 conversion are host proof obligations.

## atomicity

All extent/framing/identity/staleness/receipt/phase/controller/risk/counter checks precede the single first copy_range to output. Refusals therefore leave output untouched at pseudo level; mutable alias rejection is delegated to fixed foreign-buffer wrapper. Full u64 status preserves4<<32 wrapper errors. Compiler correctness is conditional and new ABI qualification still required.

## counter_scope

PLAN reserves high+1 while parent active. ACCEPT moves active to candidate and increments epoch. ROLLBACK publishes original parent content under fresh high+1 and increments epoch/revocation. REVOKE preserves active content but increments epoch/revocation. Every increment checks MAX_U64 before writes. Trusted initial registry state, one durable writer/handle fence, and active-artifact/generation coherence are assumptions.

## non_mirror_matrix

17 explicit expected success headers are literal, not computed by a Python copy of risk_verdict. Cases include original objective FAIL despite positive native summary; primary-zero strict failure; separate sign-definite failures and straddling unresolved cases; stale generation/epoch/revocation/sequence; changed identity; receipts; overflow; full-u64 alias errors. These are finite counterexamples/ABI tests, not proof of all possible states or actual model quality.

## early_rollback_boundary

The bridge accepts old rollback sequences10/11 only. Legitimate old first/second gate failures may restore atseq8/9, which this bridge refuses. It must not be called coverage of all old early-failure cleanup paths. Safe refusal does not establish a published RESTORED generation; physical host cleanup and quarantine remain separate.

## encoder_boundary

wire.event masks Python ints into u64. It is a synthetic framing helper, not an authenticated production interval decoder. A future real encoder must enforce signed range and exact outward rounding before framing; native bytes cannot reveal a wrapped out-of-range source integer.

## timing

Build1shared API includes internal object/link; no independent old image build/call. Original compiler/support exact identity, HIA namespace inverse exact AST checked before emission, emitted artifact pinned. Per-process CPU/AS not aggregate; H configuredCPU0/MemoryMax/wall separate. Owner checks monotonic result observation after wait; late success refused. TERM2+KILL2 bounded direct-child reap, no all-descendant quiescence claim. fsync/failure receipts best effort under H hard timeout.

## preexecution

0 H/process/AST/Python import/fixture construction/compiler/native/model/DP/solver/checkpoint/production/ref in this review.

## 保留边界

- Scope is prebound research transaction, not autonomous planning or production deployment.
- Old early controller recovery seq8/9 safely refused; bridge supports seq10/11 only.
- Fixture modulo-u64 encoder is not an authenticated outward interval decoder.
- Opaque digests require host evidence authentication and common durable writer/handle fence.
- fsync/final directory_sync or hard termination can prevent complete OWNER_RESULT; missing result does not prove native0.
- Inherited limit rejection is possible; no permission to raise/bypass hard limits.
- MATH_AND_ABI retains historical phrase 'the48 synthetic tests'; final executable matrix and owner are52, no additional48 execution.
- Root must bind original successful/reaped build and exact BUILD_BINDING before separate qualification GO.

详细身份、全部fixture名称与精确code diff见同包JSON。v1和中间v2保留不执行；静态通过不代表模型质量、生产接线、崩溃恢复或全局最优规划已证明。
