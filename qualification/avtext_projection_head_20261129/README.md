# Fixed AVText selected projection-head research lane

This source-only crate compiles the same scalar kernel used by the dedicated
Runtime `avtext_projection_head24576_v1` route. Its thirteen synthetic controls
do not include private checkpoints, cached feature values, labels or saved logits.
The ordinary full Runtime CI remains mandatory for the lifecycle and MCP binary.
Root Cargo.toml and Cargo.lock are unchanged.

## Fixed scope

The route accepts only the original seed137, epoch4, 126-tensor parent
`255031c5ddab84733967a3dc595c6075dbfce0e4b1f912e50e03b311c466b94b`.
It changes only `out.1.weight[256,96]`: the original selected index5, gain7/32
head, 24,576 F32 words. It cannot propose another head, change the encoder,
select other tensor offsets or expand the generic 1024-word editor. The old
19008-word flow-fold profile is separate and unchanged.

The original W0[96,256] bytes are transposed word-by-word only for exact comparison
with the admitted parent head. The selected native head is already transposed
and authenticated. Every byte outside this one head remains identical. Binding
a retained candidate restores its original head in memory and authenticates
the complete canonical parent, without relaxing the original parent decoder.

## Cached-prefix qualification and original objective

A fixed 2,604,032-byte packet binds the original producer lineage, W0, selected
head, TEXT72, DEV1147, held1311, raw labels and four original full score arrays.
All eleven section SHA256 values and the full header are checked before numeric
or label decoding. A phase projects both modalities with the same actual head,
normalizes with F32 epsilon1e-12, computes the F32 dot product and then multiplies
by12. It uses the original stage4 task: cyclic within-task label rotation for
tasks0 through4, current task4, past tasks below4, protected tasks6 and above.
Future task5 rows remain in full score/argmax comparisons and are excluded from
quality loss means.

The F32 exp/ln and pairwise F32 reductions are a concrete native implementation;
they are not assumed bit-identical to PyTorch. Actual qualification requires
every original score comparison at max abs2e-5, every row's first argmax equal,
each original F32-derived NLL/top1 within2e-6, and exact group/correct counts.
Both DEV and held must satisfy the original current NLL gain>=0.10, past gain>=0.05,
protected NLL increase<=0.10 and protected top1 loss<=0.02. DEV protected integer
correct-count loss must also be<=10. No threshold is adapted after observing
a native result. Held rows were previously observed; this is not a new blind study.

One phase has107,483,136 linear scalar products,647,680 normalization square
products and176,976 score scales. The three phases are parent, selected and
restored, each charged once. There is no new Torch projection, encoder forward,
gradient step, fit or candidate search. The original GGN fit did use gradients;
its original cost and the eight-candidate posthoc search remain historical cost.

## Transaction and recovery

The existing REA owner and shared cohort lock admit the closed profile. Preparation
authenticates input/source and checks the exact576-bit norm without a forward
or publication. Roundtrip requires that prepared ID and opens one original60-second
Linux same-boot window, with20-second nonrefundable phase caps. Full input binding
and numeric decode precede the last synchronous Instant/BOOTTIME/original-wall
check at the sole scientific entry. The phase deadline is cooperative, not an
OS hard-realtime guarantee.

The fixed packet and up to three complete707,904-byte score files have four
closed names within a12MiB journal budget. They do not enlarge the generic
512KiB JSON manifest cap or two-file artifact quota. Each score binary is durable
before its result. A crash in that gap leaves an uncertain charged phase and
does not permit replay. The complete final result and checksum share one record.

The mandatory inverse restores every original model byte and its complete
function capsule. Complete restored scores must equal the original parent phase
byte-for-byte. Recovery may use the retained packet after the workspace packet
or parent source disappears. Expiry, source/executable drift or a charged phase
permits byte restoration only, without another forward. No production pointer,
normal route, optimizer state or session authority is supplied by the caller.

## Validation

Run the normal repository gates in GitHub CI. The independent source workflow
also runs the locked standalone kernel check, Clippy and thirteen pure controls.
Ten additional closed-scope, exact-norm, clock, quality and final-envelope controls
run in the unchanged isolated full Runtime test configurations. Passing these
source controls is not actual private cached-score or MCP qualification.
