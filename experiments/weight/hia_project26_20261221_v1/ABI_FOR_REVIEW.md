# 26-limb exact F32 half-line projection — ABI v1 (source only)

## Scope

The input is a signed exact ratio `(-1)^negative N/D`, where `0 <= N < 2^1617` and `0 < D <= 2^1075`. The denominator limit is inclusive and can require 1076 bits. Both magnitudes use exactly 26 little-endian u64 limbs (1664 magnitude bits); sign is separate. No input is rounded, truncated, reduced by a lossy conversion, or interpreted by hardware floating point.

The result is the intersection of a declared nonempty finite-F32 numerical-rank domain with GE/GT or LE/LT. It does not choose a rank, create weights, qualify a model, authenticate a checkpoint, or evaluate an NDU objective. Upstream zero-feature/constant constraints must be handled upstream; denominator zero is refused.

## Native call and complete symbols

Core target: `wsp_f32_project26(input:readbuf, output:mutbuf, workspace:mutbuf) -> u32`, effects `(read,write,trap)`.

The opt-in **research** profile is `hepta.hia.program.direct-linux-x86_64-borrowed-bytes.v1`. It expands the three loans, in order, to six native u64 words: `(input_pointer,input_length,output_pointer,output_length,workspace_pointer,workspace_length)`. Its native return is **full u64**, not truncated u32. High32 is the wrapper status; low32 is Core status only when high32=0.

`FOREIGN_BUFFER_EXPORTS=(("wsp_f32_project26",1040),)`. The complete expected ELF global export set is **three** symbols: `wsp_f32_project26`, `ip_bitlen64`, `ip_pack_positive_grid`. The last two remain scalar exports under the pinned compiler's default scalar-entrypoint rule; this source does not mislabel the complete symbol table as one export. Only the projection target is called externally in the proposed gate; scalar-helper direct calls are zero. All other functions take loans and are internal.

The program deliberately has no nominal/scalar `exports(...)` declaration because that contract cannot be extended with borrowed-byte exports. It uses primitive v9 u64 little-endian loads/stores. This is distinct from the installed scalar MCP profile and from its limited acyclic machine-refinement verifier.

## Input: exactly 480 bytes

All header words are unsigned little-endian u64.

| Byte offset | Meaning |
|---:|---|
| 0 | `0x0031563632504648`, bytes `HFP26V1\0` |
| 8 | version 1 |
| 16 | declared input length 480 |
| 24 | limb count 26 |
| 32 | control: bit0 negative, bit1 closed, bit2 LE; all upper bits zero |
| 40 | inclusive lower numerical rank |
| 48 | inclusive upper numerical rank |
| 56 | reserved zero |
| 64–271 | N, 26 little-endian u64 limbs, low limb first |
| 272–479 | D, 26 little-endian u64 limbs, low limb first |

`K=0x7f7fffff`, `M=2K=0xfefffffe`. Input requires `0 <= lo <= hi <= M`. Rank below K is the negative finite word with magnitude `K-rank`; rank above K is the positive word with magnitude `rank-K`. Both zero words share rank K. A negative sign with N=0 is admitted as exact numerical zero; input bytes remain unchanged. No later parameter-storage zero-sign rule is selected here.

## Output: exactly 64 bytes

| Byte offset | Meaning on success |
|---:|---|
| 0 | `0x0031523632504648`, bytes `HFP26R1\0` |
| 8 | version 1 |
| 16 | DONE=1, written last |
| 24 | `(upper_rank << 32) | lower_rank`; empty is canonical 1 (lo=1, hi=0) |
| 32 | computed ceiling boundary for N/D if GE, or -N/D if LE; range 0..M+1 |
| 40 | magnitude N bit length |
| 48 | D bit length |
| 56 | reserved zero |

The strict upper half-line is obtained by numerical reflection `M-ceil(-threshold,closed)`, with the past-end boundary handled before subtraction. DONE and Core status zero together describe a finished arithmetic result; an empty interval is an ordinary successful result.

## Workspace: exactly 1040 bytes

Five disjoint 208-byte magnitude slots: N at 0, D at 208, T at 416, U at 624, R at 832. After all input admission succeeds the entire workspace is zeroed, then original N/D are copied. N/D are never modified afterward. Range comparison, alignment, and restoring division use T/U/R. The full final workspace is retained, not replaced by a digest or synthesized success state. The independent reference predicts every workspace byte with closed-form bigint quantities, without simulating limb carries/borrows.

## Return and no-write rules

Core status precedence follows the actual checks below:

| Core status | Meaning |
|---:|---|
| 0 | complete result, including an empty intersection |
| 1 | any actual input/output/workspace length mismatch |
| 2 | magic/version/declared length/limb count/reserved header mismatch |
| 3 | control reserved bits |
| 4 | reversed or nonfinite numerical-rank domain |
| 5 | N bit length exceeds 1617 |
| 7 | D is zero |
| 6 | D exceeds inclusive `2^1075` |
| 8 | internal shift/borrow/quotient/binade/packing invariant failure |

Statuses 1–7 are returned before any output **or workspace** store. Status8 may retain a partial workspace but leaves output unchanged; a fatal platform interruption can leave an unknown prefix and is not covered by a crash-recovery claim. Successful output writes all eight words, with DONE last. Inputs are read-only for the complete call.

The pinned wrapper's high32 statuses are 1 extent, 2 null nonempty range, 3 wrapping address, 4 alias involving a mutable range. Those checks precede Core and memory writes. They do not prove pointer liveness, allocation provenance, ownership, or the caller's immutable-input discipline. The host must provide live, correctly sized, disjoint ranges and keep them stable for this synchronous call. LP64, little endian, x86-64 Linux and the pinned compiler remain explicit assumptions.

## Qualification status

This ABI and its generators/reference/case declarations are new source. The prior 52-case scalar qualification does not qualify this wider input path, the v9 word-buffer operations, or this complete image. Proposed 56-case functional qualification is separately frozen in `FUNCTIONAL_GATE_PLAN.json`; no model, actual all147 matrix, candidate selection, native call, reference calculation, or machine build has yet run for this ABI.
