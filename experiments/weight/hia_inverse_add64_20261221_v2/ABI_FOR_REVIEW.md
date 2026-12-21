# SOURCE_ONLY bounded inverse-add64 ABI

Target: `wsp_inverse_add64`; three independent buffers / six native arguments;
complete return `u64`, high 32 wrapper status and low 32 core status. No floating
opcodes or host floating arithmetic. Actual compiler exports remain to be
checked after the future, separately admitted build. Expected public exports:
`ip_bitlen64` and `wsp_inverse_add64`; the host calls only the latter.

## Input: 64 bytes, little-endian u64 words

| Offset | Field |
| --- | --- |
| 0 | magic `HIA64V1\0` |
| 8 | version = 1 |
| 16 | input bytes = 64 |
| 24 | binary64 threshold t, including original signed zero |
| 32 | binary64 fixed addend c, including original signed zero |
| 40,48,56 | reserved = 0 |

Both numeric magnitudes must be strictly less than 2^508. Comparing the unsigned
sign-cleared word with `(1531<<52)` enforces this and rejects every Inf/NaN.

## Output: 64 bytes

| Offset | Field |
| --- | --- |
| 0 | magic `HIA64R1\0` |
| 8 | version = 1 |
| 16 | DONE = 1, stored last |
| 24 | least numeric binary64 threshold q; zero is canonical +0 |
| 32 | actual numeric predecessor p(t); zero is canonical +0 |
| 40 | flags: bit0 closed, bit1 N<0, bit2 N=0, bit3 exact cut; other bits zero |
| 48 | bit_length(abs(N)) |
| 56 | `(k<<53)|quotient`, quotient in low 53 bits, k in high 11 bits |

`closed = (t&1)==0`; N=(I(p)+I(t)−2I(c)), I(w)=value(w)·2^1074.
`k=max(bit_length(abs(N))−53,1)`. For N=0, quotient=0,k=1,exact=true.

## Workspace: 832 bytes

Four little-endian 26×u64 unsigned magnitudes: M at0, T at208, C at416, N at624.
On success: M=abs(I(p)+I(t)), T=abs(I(t)), C=2abs(I(c)), N=abs(I(p)+I(t)−2I(c)).
All 104 words are written deterministically; no padding or truncated high bits.
The integer N sign is only in output flags. Raw signed-zero input words remain
in input; integer zero has no negative sign.

## Failure and caller obligations

1: lengths; 2: header/reserved; 3: threshold domain; 4: addend domain.
These checks happen in that order, before any store. 5: internal carry/borrow
or bit capacity; 6: impossible quotient/pack range. Internal errors after work
initialization may leave partial workspace, but output and DONE remain untouched.
No error output is a usable threshold; no same-call retry is implemented.

Host must provide valid, independent, non-overlapping input/output/workspace,
read-only immutable input and the specified 64-bit little-endian ABI. Buffer
lengths and header do not establish checkpoint/state/law provenance. The future
planner adapter must bind those identities separately. This arithmetic primitive
does not operate on general Fraction inputs or update parameters/owner state.
