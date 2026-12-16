# Exact finite-word projection and patch ABI

This is a planner for a fixed, source-bound three-bias support. It does not evaluate a neural network.

## 1. The physical-to-logical join

LAYOUT.json binds three original source byte streams. The original NumpyPolicy.predict computes the four-output affine head and returns

    q = [0, out[0], out[1], out[2], 1 - 2*p, 2*p - 1],
    p = sigmoid(out[3]).

The original joint_task.ACTIONS fixes STOP, WAIT, READ, REPAIR, SUBMIT_0, SUBMIT_1 in that order. The previously executed fit53_adapter.head explicitly packs each w2 row's 48 binary64 values followed by the corresponding b2. Consequently:

| Logical action | Affine row | Bias word | Byte offset |
|---|---:|---:|---:|
| WAIT (1) | 0 | 48 | 384 |
| READ (2) | 1 | 97 | 776 |
| REPAIR (3) | 2 | 146 | 1168 |

Row3 (words147..195) is the Belief logit. STOP and two terminal scores are not extra physical rows. This proof depends on the exact source and schema, not on inferring a 49-word stride from a six-action mask. The host binder refuses changed source pins, family, dimensions, row shapes, action names or indices. The native entry independently refuses any header/layout-digest/action/index mismatch. A fabricated matching digest is not caller authentication; that remains the trusted owner boundary.

## 2. Finite binary64 order

Let S=2^63, M=2^64-1, and w be the raw little-endian binary64 word. Define

    R(w) = w XOR M  when sign(w)=1,
           w XOR S  when sign(w)=0.

Its inverse is r XOR S for r>=S and r XOR M otherwise. Finite words occupy precisely the contiguous rank interval [0x0010000000000000, 0xffefffffffffffff]. R is strictly increasing in real value, with the sole zero-value tie ordered -0 before +0. Within each nonzero sign, binary64's exponent/significand encoding gives monotonic magnitude; complement reverses negative magnitudes. The zero ranks are adjacent: R(-0)=S-1 and R(+0)=S.

For finite endpoints lo,hi with R(lo)<=R(hi), define

    r*=min(max(R(parent),R(lo)),R(hi)),  w*=R^-1(r*).

This selects a finite word inside the exact closed machine-word interval. It uniquely minimizes integer rank distance to the parent. It also minimizes absolute exact-real value difference: if the parent lies inside, distance0; below the interval, every permitted value is at least the lower endpoint; above it, every value is at most the upper endpoint. Signed zeros can produce more than one real-distance minimizer. The contract selects the clamp representative, **not** the lowest-rank representative among all equal numerical-distance words. No claim of full (-objective,absolute-delta,axis,word-rank) optimization follows.

For three independent boxes the three clamps minimize the sum of coordinate absolute distances, and any nondecreasing separable function of these distances. They do not optimize a coupled constraint, score margin, model quality or NDU value. Safe or useful boxes must be proved by an external source-bound compiler/certifier. Nothing here discovers them.

## 3. Exact wire format

All fields are unsigned64 little-endian integers. External JSON word values use fixed16 lowercase hex strings, not JSON numbers. Base is1568 bytes (196words). Request is216 bytes:

| Bytes | Meaning |
|---|---|
| 0..63 | magic HQ64BOX1, version1, feature width48, physical rows4, logical actions6, ContinuationQ tag3, Affine tag4, fixed support mask7 |
| 64..95 | exact32 bytes of LAYOUT.json SHA256 |
| 96..135 | action1, index48, expected old word, finite lower word, finite upper word |
| 136..175 | action2, index97, expected old word, finite lower word, finite upper word |
| 176..215 | action3, index146, expected old word, finite lower word, finite upper word |

The144-byte result contains three24-byte forward records (index,old,new), then their three inverse records (index,new,old). Every record exists even for a no-op, so record count and support never depend on numerical equality. Exact same-word no-ops preserve negative zero. The existing WSP18 primitive accepts such ordered finite records.

Success returns144. Kernel refusals return distinct u32 values fffffff1..fffffff5. The foreign ABI returns a fullu64: wrapper errors occupy the high32 bits (alias=4<<32). Never truncate the return to32 bits. The planner output is not a state transition or a quality receipt.

## 4. Prevalidation and finite bounds

Before the first put, entry checks all buffer extents; all12 header words; all196 finite base words; all three action/index pairs; all expected old words; finite endpoints; rank ordering. For j<196,8*j<=1560, so a complete8-byte base load stays within1568. For j<3, record offsets stop at208; each8-byte load stays within216. Forward/inverse writes stop at136 and stay within144. Counters and offsets are far below u32 limits. R uses only bounded u64 xor/and/comparison, not floating arithmetic or a BLAS context.

For rejected inputs there are zero put operations. A foreign mutable/read alias is rejected before entering Core by the inherited borrowed-buffer ABI. That wrapper property remains pending qualification for this new image; host bytearray tests alone cannot establish it.

On success every forward index is exactly48,97,146, increasing and in range. Old words equal the captured head. New words are finite and in bounds. Applying the original word-patch semantics therefore changes only these three positions; applying the inverse restores every one of the196 original words. This is a parameter-view statement. Restoring a checkpoint container, durable journal, gzip bytes, generation/epoch, caches or live service is separate host/owner work.

## 5. Reuse and arithmetic distinction

private-ci weight_edit.rs at3437790263125c61b82e2cb2f78ef4d98a461e5d already implements source-bound affine-row compilation, target/decoder tags, preservation constraints, reorthogonalized row QR and representable-delta checks. This addition does not duplicate that solver or treat its output as quality evidence. It reuses the typed ContinuationQ/Affine interpretation and supplies a much narrower native support-constrained word-choice primitive.

That compiler's historical fit53 FMA run changed32 protected Q words and was rejected. Its later separate multiply/left-to-right dot is not automatically the original NumPy matrix multiply. This integer planner adds no FP operation and proves only its word-level result. Even unchanged Belief words do not by themselves prove terminal-score words remain unchanged under every numerical context. Full actual Actor/representation/terminal-word and both-law risk gates remain required.

## 6. Owner integration boundaries

The existing owner authenticates checkpoint, encoder, state schema, decoder, frozen objective, evidence producer and generation before consuming a plan. It must recheck current generation/revocation and actual parent preimage before edit. The existing domain INSPECT is a prebound transaction entry after candidate planning; this planner does not turn it into autonomous circuit discovery.

A planned candidate is not ACCEPTED. Missing, pending, failed or unknown verification stays rejected/unresolved. The previous actual192 or other model's certificate cannot be inherited without exact applicable candidate/action/law authority. An unknown native effect is not replayed; persistence failure after a native effect still requires reconciliation. This package does not claim crash-complete automatic rollback.

## 7. Verification scopes

The frozen host check executes the actual pseudo with checked integer/buffer primitives, compares63 cases against an independent Fraction/order implementation, checks315 exact nearest-distance inequalities over explicit five-word intervals,14 malformed host bindings,2 positive host joins and3 original source hashes. It is not a Core/native run.

A separately authorized one-build/66-call qualification is prepared:63 semantic cases,2 foreign output-alias refusals and1 unaligned-buffer success. No old qualification, old native patch, real model, feature generation, DP or solver is invoked.
