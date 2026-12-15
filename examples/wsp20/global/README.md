# WSP20 · Cross-hour NDU feedback in HIA

This offline runtime executes the R20 joint controller on a 32-interval threshold grid. It edits an initially empty private image of a controller head. Neither the source model nor the market archive is writable through the interface. The existing R20 C++ solver constructs the tables from a joint empirical event law. HIA executes the resulting program. Model fitting, observation encoding and market data access remain outside the HIA kernel.

## Measured parity

Each clock covers nine reused dates and twelve combinations of delay and fee. Each combination follows its own feedback path. The host supplies a realized payment and successor state only after the native call has committed the current action.

| Clock | Slots | Memory updates | Noninitial pairs carried across an hour | Missing payments | Max absolute daily NDU error |
|---|---:|---:|---:|---:|---:|
| Y | 4,320 | 3,483 | 242 | 19 | 1.78e−15 |
| W | 864 | 696 | 24 | 12 | 1.11e−15 |
| X | 864 | 684 | 21 | 0 | 1.33e−15 |
| Z | 3,024 | 2,554 | 221 | 0 | 1.89e−15 |

All 432 paths matched the floating reference at each of 9,072 slots. The comparison includes the STOP marker, action, rights, time, halted and pending flags, and both memory indices. Daily lower and upper NDU values differed by at most 1.89e−15. The host recomputed known cash identically. The 31 unpriced actions count repeats across scenarios. The exercise compares implementations on a fixed archive. It supplies no fresh evidence of profitability or settlement availability before the next slot.

## Reproduce

Use Linux x86-64, Make, a GNU C++ compiler, Python 3.11+, NumPy and a trusted [Hepta checkout](https://github.com/TrillionniumFoundation/Hepta/tree/4eb5d1242f49745f5bceb2134e2db5f189952478). The optional historical replay needs SciPy, the private R20 utility directory containing `law.py`, `bounds.cpp` and `replay.py`, and the private R13 sample. Keep all paths and data local.

```sh
make test HEPTA_SRC=/path/to/Hepta
OPENBLAS_NUM_THREADS=1 python3 -B verify.py "$UTILITY" "$R13/control/sample.npz" >target/result.json
cmp verification.json target/result.json
```

The synthetic tests build pinned direct machine code and require no historical inputs. They compare 2,805 feedback calls across all 561 ordered threshold pairs with a rational oracle, check 240 daily settlement paths, exercise STOP and missing quotes, test stale previews, and reject invalid inputs. The replay verifies the sample and independently pinned program digests. It also truncates, extends and flips one bit in the actual image, and injects interruptions after the third page and during replay after eight pages. Both interruption tests restore the original blank digest. Verification fails if the reference program bytes differ. Compiler and numerical library differences upstream can change those bytes.

## Native interface

The little-endian program is 7,391,736 bytes. It concatenates the row-major F32 action table `W[40,9,3,561]` and F64 lower table `L[41,9,3,561]`. The host validates every word, checks the expected SHA-256, requests HIA writes in chunks up to 1 MiB, rehashes the readback, and quantizes only its lower table into signed integers with scale Q = 2⁵⁰. It selects the current W page and the next L page by time. Short days start at index 40 minus the number of slots. HIA indexes all other dimensions.

| Native entry | Inputs and action |
|---|---|
| `w20_pick` | Current W page, mutable six-i64 state, current observation id. Return 0 WAIT, 1 Call, 2 STOP or 3 Put. Save code plus one as pending. |
| `w20_feedback` | Next L page in Q units, state, successor id, payment in Q units and quote flag. Charge one right for a trade, refill after each fourth slot, update memory and clear pending. A missing traded price or STOP halts the day. |
| `w20_ndu` | One day of 4 to 40 payments in Q units with −9Q for missing, and a three-i64 output for daily lower, upper and missing count. |
| `w20_swap` | Expected page, replacement page and mutable scratch. Check every expected byte before writing. Reverse by swapping the two input roles. |

The state holds absolute slot, remaining rights, lower and upper indices, halted flag and pending code. The caller starts with two rights, indices (0,32), and both flags clear. Pick and feedback must alternate. After a halt the kernel keeps returning STOP, which contributes no trade. Each buffer argument uses a pointer and byte length. Inputs must remain valid and disjoint from mutable buffers. The last three entries return zero on success. All entries return 65535 on invalid arguments inside the documented buffer limits.

For an index i, project `x(i) = i/4 − 4` to `clip((x(i) − payment) × 16/15, −4, 4)`. Call the two projections A and D. Enumerate the neighboring lower and upper grid indices u and v, skipping u > v. Select the largest

```text
L[v(v+1)/2 + u] − max(0, x(u) − A, x(v) − D)
```

by increasing v then u, retaining the first tie. The HIA implementation uses denominator 15Q through clipping and ranking. No integer division rounds a projected threshold before the corner comparison. Finite payments can be clipped to ±8 for both projections and utility because larger payments already saturate for every feasible future value. Input conversion uses nearest-even rounding. Discounting in the backward NDU fold uses nearest with half ties away from zero. A missing payment sets the lower and upper continuations to −4 and +4. Each finite slot uses `clip(payment + (15/16) continuation, −4, 4)`.

For fixed actions and missing flags, each finite step contributes at most 1/Q from payment and discount rounding. The geometric error against exact arithmetic is bounded by 16/Q. This estimate applies to the NDU fold only. Rounding can change a near-tied grid decision on other inputs. The measured zero action and memory differences apply to this replay.

## Scope of rollback

The preview is a single-owner in-process scratch object. Only a complete, rehashed image becomes usable. The host invokes reverse HIA exchanges in reverse order on normal exit and on exceptions. It checks the restored digest before reporting success. Each page rejects a stale before-image without changing that page. A failed reverse exchange invalidates the preview and raises an error. This example contains no persistent writes, cross-process synchronization, broker integration or live model activation.
