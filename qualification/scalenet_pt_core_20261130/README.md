# Fixed ScaleNet four-storage PT research core

This isolated Rust stage implements the complete stored-ZIP byte transform for
the fixed ScaleNet family: center[3,64] and head.0.weight, head.1.weight and
head.2.weight[16,64], totaling3264 F32 words. It does not increase the generic
Runtime1024-element edit cap or grant a new MCP operation.

A source must match a complete checkpoint SHA, byte count, complete data.pkl
SHA,36 member hashes/offsets/flags/CRCs and the fixed30-tensor mapping before the
four targets are admitted. The four selected tensors must be finite F32,
contiguous full independent storages with offset0; no other mapped tensor may
alias them. Candidate bytes are copied only into those payloads and their ZIP
CRC fields. All other physical bytes, pickle, metadata, directories and tensor
storages remain exactly unchanged. The complete candidate ZIP is reparsed and
every member CRC checked. No Python or pickle is executed by the Rust core.

The source hashes of the two original4,200,045-byte parents are known. Their
complete storage/alias/offset pins are still pending independent inventory;
original_profiles.json deliberately has layout:null and original admission
refuses. The public-fixture type cannot construct OriginalSource or
PreparedOriginal, and it explicitly refuses either original whole-file SHA.
Do not replace pending pins with caller-supplied layout assertions.

The proposal is an external research input in the fixed tensor order. Its
provenance is an unauthenticated claim: this core does not implement CCA, NDU
optimization, model inference, gradients, quality assessment or adoption.
The preparation has no mutation authority. PreparedOriginal is reserved for a
subsequent same-owner Runtime adapter; it is not a generic artifact write grant.

## Qualification

Nine Rust controls cover fixed multi-storage transforms, exact KEEP, finite
words, size limits, complete source/member pins, aliases/strides, overlap and
encryption rejection, CRC rejection, source-type separation and bounded ZIP64
footers. The independent Python control creates a real public30-tensor PT with
Torch2.6.0+cpu, validates the metadata mapping, invokes the native byte core,
loads parent/candidate/restored using weights_only=True and checks every tensor,
dtype, shape, alias and protected physical byte. It also makes two refused
native calls with a NaN and a truncated proposal. None of those are original
model calls or neural forwards.

The public fixture CLI writes an original copy, a candidate and a restored copy
in a new directory solely for binary-format qualification. It does not stand
in for the retained Runtime owner, effect fence, quota reservation, crash or
response-cancellation behavior. Those remain the next integration stage:
reserve and sync the whole original PT before publishing an owned candidate,
always compensate it, and recover after source/session loss under the original
current owner/policy. A missing inverse or unknown attempt may not replay the
candidate. No training checkpoint or live pointer is a write target.

All results are separate from the source protocol. Format/build/control
failures remain evidence; synthetic passing tests cannot establish original
admission or original model quality. Complete public source and fixtures may
be retained; original checkpoints and parameter payloads must stay private.
