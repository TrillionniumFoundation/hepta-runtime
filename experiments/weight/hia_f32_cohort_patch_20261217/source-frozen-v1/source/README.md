# Research HIA F32 batch editing inside the original cohort owner

## Scope frozen before the first build

This is a byte-edit primitive, not a floating-point optimizer or a complete HIA
model owner. The existing Rust owner still admits safetensors descriptors,
checks each member and global exact L2 budget, verifies the full model SHA,
retains its original request journal, and publishes an immutable candidate plus
reverse edits. No production service or MCP registration is changed.

The opt-in Rust path obtains replacement bytes by actually calling the HIA ELF.
It independently requires those bytes to equal the user's admitted replacements,
then passes the native output into the original byte stream transformation.
The original transformation rechecks expected source bytes and complete
source/target hashes. No new transaction or alpha ledger is introduced.

## Native contract

The export is `hia_f32_patch_batch_v1`. Its Core parameters are two `readbuf`
loans, one `mutbuf` loan, one `u64` model size, and two `u32` F32 bound words.
The direct borrowed-byte C ABI expands each loan to pointer/length, then packs
the wrapper status into the high 32 bits and the Core u32 status into the low
32 bits of the returned u64. Zero is success. Every range is bounded by 1 MiB;
the qualified wrapper rejects null/nonempty, address-wrap and mutable alias
ranges before entering Core. Real pointer liveness and correct allocations
remain host responsibilities, established here by separate private Rust Vecs.

The snapshot contains exactly four original bytes per edit. Records are five
little-endian u64 words per edit:

1. Admitted tensor beginning file offset.
2. Admitted tensor ending file offset, exclusive.
3. Flattened element index in that tensor.
4. Absolute file offset of the edit.
5. Expected F32 word in the low 32 bits and replacement word in the high 32 bits.

There are 1 through 1,024 records. The source model size is bounded by the
original owner's 2 GiB limit; this does not copy or parse the whole checkpoint
inside HIA. The largest record buffer is 40,960 bytes and each word snapshot or
output is 4,096 bytes. The primitive receives descriptor commitments from the
Rust parser; arbitrary caller-supplied descriptors are not authenticated by HIA.

HIA verifies begin < end <= model size, word-divisible span length, index within
that span, and the exact offset. It checks bounds before multiplication/addition.
Sorted offsets must be at least four bytes apart across the entire batch. It
compares every expected word with its actual snapshot word and rejects all
NaN/infinity bit patterns. Both original and replacement values must lie inside
one common, inclusive numeric range supplied as exact finite F32 bit words.
There is no binary64-to-F32 conversion of bounds. Different per-tensor numeric
ranges are unsupported by this v1 primitive and are not silently approximated.

Only range comparison treats negative and positive zero as equal; expected
word matching and resulting bytes preserve all 32 bits. Finite subnormals are
preserved without arithmetic, flushing, quantization or conversion. Integer
monotone bit ranks implement the numeric ordering. The independent synthetic
oracle embeds F32 exactly in Python binary64 and compares its numeric values.

Every record is checked before the first output store. On rejection the output
buffer remains byte-for-byte unchanged. On success HIA copies the packed
snapshot into the disjoint output and stores the exact replacements. It does
not mutate source parameters in place. Core status codes are 1 shape/model
extent, 2 bound words, 3 tensor span/index/offset/order, 4 expected-word mismatch,
5 nonfinite word, 6 numeric range, and 0 success.

## Identity and recovery

Only `weight_cohort_hia_owner` accepts an operator-installed profile and ELF
path on its process command line. Public MCP patch/restore parameters remain
unchanged and cannot select a native library. The profile SHA is explicit;
the profile pins the ELF SHA, HIA source identity, compiler-closure identity,
ABI, common range and resource limits. Provenance labels in that profile are
operator-trusted claims; hashes do not independently prove a compiler theorem.

The loader snapshots the SHA-matching ELF into a Linux sealed memfd, checks the
write/grow/shrink/seal seals and loads that immutable inode. The native call
cannot follow a later pathname replacement. The loader, libc and qualified ELF
remain trusted; there is no claim of containment against malicious native code.

The execution record, including kernel/profile identity and snapshot/record/
output digests, enters the original manifest and request digest. The original
journal therefore refuses the same request under a different kernel or profile.
The original source-implementation pin also includes the new Rust module.
Reverse edits require the same kernel/profile as their original patch. A new
owner binary must not reconcile frozen v4 effects under its changed source pin;
retain the original v4 binary for its original journals. No ledger is rewritten.

This operation has the same bounded interruption limits as the existing owner:
an error before publication does not publish a candidate, while lost replies
after a possible effect require reconciliation of the same original request.
It does not promise automatic rollback from arbitrary process termination or
reinterpret a missing response as a completed operation.

## Source and qualification plan

Runtime source is based on the five-source v4 research branch at
`ea660eb7ab4fa0d5da88c728e6cb8288c4ef876b`; unchanged lower owner files match
`8d2cb6168d03ab03a3a0fc525342efef29c478e8`. The two source files used to construct
the patch are included and pinned. The HIA compiler's exact 38-source closure
is the already qualified direct x86-64 closure; no compiler tree is modified.

Before any build, the complete new source and hard budgets are frozen in a
separate protocol. Native kernel qualification has a 90-second outer deadline,
60 CPU seconds, 512 MiB address-space cap and at most 2,048 actual calls. Cases
include complete-batch failures, expected mismatches, every NaN/infinity class,
span boundaries, overlap, exact negative-zero behavior, subnormals, 1,024 edits,
guard canaries and exact reverse edits. Two distinct HIA ELFs are built solely
to test refusal of a changed kernel under the same transaction identity.

Rust integration qualification uses the actual owner executable and synthetic
six-word safetensors, with at most 32 calls and 20 seconds per call under a
180-second outer deadline. It checks exact candidate bytes, idempotent retry,
changed kernel/profile refusal, no new publication after failed batches,
reverse byte restoration and original-v4 reconciliation if its frozen binary
is supplied. It performs no Actor, world, holdout, optimization or cloud task.
The scoped isolated Rust build is single CPU, nice 15, 12 GiB address space,
600 seconds maximum, unchanged Cargo.lock and offline dependencies. Resource
and toolchain availability must be observed before running it.

The local executor currently has no Rust compiler. HIA-kernel qualification and
Rust-owner qualification are separate records: a successful HIA test cannot
stand in for a Rust build or owner run. Full repository dev-server format/check/
clippy and both feature nextest gates remain separate and unexecuted unless an
actual later receipt records them. The earlier configured dev host DNS blocker
is not re-probed by this research package.
