# v412 saved-output necessary gate

## Scope and return contract

The native entry retains the six-argument ABI `(src_ptr, src_len, out_ptr, out_len, workspace_ptr, workspace_len) -> zero_extended_u32`. It consumes **saved outputs**, never evaluates a model, softmax, CE, norm, provenance hash, or NDU. Its two predicates are strict PRICE fit-count gain and exact preservation of the three saved guard channels. They are necessary subconditions of the already frozen full research gate.

Every returned result has `full_quality_established=false`; no branch retains a candidate. Subset pass returns **14**, writes only the 128-byte quality witness, and leaves the workspace and old output prefix unchanged. Valid subset failure returns **8**, performs the existing original-copy / A-only apply / full-restore transaction, and records all three complete working images. Failure of an input check returns a located code before **any** store. The original norm flag remains a recorded sufficient-gate observation. A false flag is not a proof that the mathematical norm exceeds its bound.

## Source layout: exactly 28800 bytes

| Range | Size | Meaning |
|---|---:|---|
| `[0,9988)` | 9988 | Frozen original adapter O |
| `[9988,19976)` | 9988 | Candidate adapter C |
| `[19976,19980)` | 4 | Canonical saved norm flag, u32 0 or 1 |
| `[19980,20032)` | 52 | Thirteen little-endian u32 profile words |
| `[20032,22720)` | 32 × 84 | Fit records, ordered indices 0–31 |
| `[22720,28800)` | 40 × 152 | Guard records, ordered indices 32–71 |

The thirteen header words are `(LE32("QS01"),1,32,40,7,2,84,152,20032,22720,28800,1,0)`. The final zero means full quality is not established. There is **no host quality Boolean** in this layout.

A fit record contains baseline ID at 0, candidate ID at 4, shared original PRICE target at 8; baseline seven BOOL mask bytes plus zero padding at 12, candidate mask plus padding at 20; seven baseline F32 PRICE logits at 28 and seven candidate logits at 56. Both IDs must equal the loop's fixed original row index; the target must be 0–6.

A guard record contains both row IDs at 0 and 4; baseline seven mask bytes plus zero padding at 8 and candidate mask plus padding at 16; 64 baseline output bytes at 24 and 64 candidate bytes at 88. Each 64-byte block is PRICE logits (28), raw PRICE probabilities (28), then ACT logits (8). Guard records do not carry an ACT target, avoiding any reinterpretation of the historical ACT-label mapping.

Both masks must contain exactly seven `01` bytes. The actual packet builder copies them from the original `INPUT_PLAN.json -> INPUT_PACK.zip` records after full original source and label joins. It does not derive masks from finite logits or fill them with newly assumed ones. The padding must be zero. Unsupported masks are rejected rather than assigned new argmax semantics.

## Workspace, output, guards

Workspace payload is exactly 9988 bytes, initially `6d`. Output payload is exactly **30220** bytes, initially `a5`. The unchanged observer places 64 guard bytes before and after each full allocation: source total 28928, output total **30348**, workspace total 10116. Output 30220 must not be confused with the former v396 allocation size.

| Output range | Size | Meaning on status 8 |
|---|---:|---|
| `[0,128)` | 16 × u64 | Original transaction header; status 8, phases 15, exact byte counters |
| `[128,10116)` | 9988 | Actual work image after whole-original copy |
| `[10116,20104)` | 9988 | Actual work image after candidate A apply |
| `[20104,30092)` | 9988 | Actual work image after full-original restore |
| `[30092,30220)` | 16 × u64 | New necessary-quality witness |

The witness words are: `LE64("QSGATE01"),1,subset_pass,baseline_correct,candidate_correct,fit_gain,guard_equal,first_flat,first_row,first_channel,first_word,baseline_bits,candidate_bits,1728,640,0`.

The last word remains zero. The 1728 count covers 32 × 14 fit words and 40 × 32 guard words. The 640 guard comparisons are ordered by row, then PRICE logits, raw probabilities, ACT logits, then word index. With no difference, `(first_flat,row,channel,word,bits,bits)=(640,72,3,7,0,0)`. A raw signed-zero change is a guard difference.

## Rejection order and codes

Before any output or workspace store, the kernel checks exact workspace, output and source lengths; canonical norm flag; original finite A words; protected candidate bytes; candidate finite A words; header; then each fixed row's IDs, target when applicable, both masks and padding, and all consumed F32 words. The old image-validation priorities remain unchanged.

Codes 1–7 retain those length/norm/image meanings. Code 9 is a header error, with header word index shifted by 8. Row errors use `reason | (row<<8) | (channel<<16) | (word<<20) | (arm<<28)`: reason 10 is row ID, 11 target, 12 mask/padding, 13 nonfinite F32; channel 3 is metadata, arm 0/1 is baseline/candidate. Nonfinite means exponent 255, including either infinity and every NaN payload/sign. The exact predeclared code is checked by the runner; the decoder alone does not prove the code was the earliest failed condition.

## Numeric order and ownership assumptions

Fit argmax uses only u32-word integer operations. First normalize either signed zero to word zero. For a finite negative word use `word XOR 0xffffffff`; otherwise use `word XOR 0x80000000`. These are nonnegative u64 values containing exactly a 32-bit key. Strict greater-than updates preserve the first numeric maximum. No 64-bit complement or FPU comparison is used; subnormals are not flushed.

The raw ABI itself cannot discover forged overlapping pointer regions. The unchanged observer and existing owner require three real owned allocations and validate their **complete address intervals are disjoint** before admission, then retain all before/after allocations and both guards. The source is wholly unchanged. This caller obligation is explicit and is not advertised as a kernel pointer-alias check.

## Required independent result checks

The runner retains the exact original process stdout/stderr, request, output and complete allocations for each call. It checks the exact frozen status and **every output/workspace byte** against the independent integer reference prepared beforehand. `verify_buffers.py` adds structural checks and witness-to-source binding; it intentionally does not recount fit predictions or rescan all earlier guard words after native execution. The frozen expected full buffers provide that independent cross-check.

Normal H termination, source/compiled-image pins, the original source-data custody chain, unchanged dependency closure and resources are still owner obligations. No buffer-only helper can establish those facts.
