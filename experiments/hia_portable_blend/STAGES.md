# Exact grayscale bytes with two portable HIA leaves

The original `gray8.hepta` single-function check is unchanged. Five
targets still decline it. The current small scalar emitters accept
constants and unsigned wrapping addition, subtraction and multiplication.
A polynomial of an integer input preserves parity for inputs of the same
parity. Here the inputs 0 and 32,640 both have even parity but the
desired rounded results are 0 and 1. Constraining every step to these
operators with no representation change cannot implement this scalar
interface.

This experiment adds an explicit two-function contract. Both stages
use the seven existing scalar object producers. Their host connection
is a fixed little-endian byte projection. The function call boundary
changes, while the final value agrees with the original checked formula.

## Wiring contract

1. Pass the four little-endian bytes of an unsigned 32-bit numerator
   to `gray_word` as four zero-extended u64 arguments, lowest byte first.
2. Serialize the returned unsigned 64-bit word as eight little-endian
   bytes. Take indices **5** and **7**, counting from zero.
3. Pass those two bytes to `gray_sat` as u8 arguments. Its return is
   the final u8. The second argument must be 0 or 1.

The function `finish` in `stages.py` implements this wiring. Byte order,
argument widths and indices are part of the manifest. Calling
`gray_word` with wider values or supplying an arbitrary flag to
`gray_sat` is outside this interface. The remaining packet bytes are
intermediate data. The returned batch report contains only final values.

## Why it works for every u32

Write the input as `N = H * 2^24 + L`, with H a byte and L the low
24 bits. The desired output is `min(255, floor((N+32640)/65280))`.
The original HIA function clamps before adding to avoid wrapping u32.

For the first leaf, let `X = L + 32640`, `D = 65280`, `S = 2^40`
and `M = 16843010`. The checker expands the actual Core into an affine
form and verifies all intermediate bounds. Its return is exactly

```
W = X * M + (255 + H) * 2^48
```

The maximum word is 143835366678298110 and fits u64. Since
`M*D = S + 65024` and `X*65024 <= 1093044011520 < S`, the upward
rounding error in `X*M/S` is strictly less than one step of `1/D`.
Thus `floor(X*M/S) = floor(X/D) = q` for every low input. The range
of q is 0 through 257. The low 40 bits of `X*M` cannot contribute a
carry when the second term of W is added.

Byte 5 of W holds `q mod 256`. Byte 7 holds
`floor((255 + H + floor(q/256))/256)`. Its numerator is at most 511.
The byte is exactly 1 when H is nonzero or q is at least 256.
Whenever H is nonzero, N is already above the saturation threshold.
The second leaf evaluates `b + (255-b)*flag`. This returns b for
flag 0 and white for flag 1. No host comparison implements clipping.

## Replay and limits

Use the trusted checkout and environment described in README.md.

```sh
python3 -IB stages.py trial --hepta "$ROOT"
python3 -IB stages.py describe --hepta "$ROOT"
```

The trial rechecks the existing 16 objects, then emits the 14 new
objects twice each. The arithmetic check enumerates all 16,777,216
low inputs in host integers, all 66,048 high-byte and low-quotient pairs,
and the 512 actual `gray_sat` inputs under the Hepta interpreter.
Together with the affine check this factors the complete unsigned
32-bit domain. It also compares the full packet and byte result against
the checked HIA function on 1,286 boundary inputs and 256 complete
pixels. This is a factored check with a trusted interpreter and host
arithmetic. It does not execute all 2^32 machine inputs.

Use a complete query from `describe.examples` with
`python3 -IB stages.py plan --hepta "$ROOT"`. To verify the output, pass
the original query and report as a JSON object with `request` and
`report` to `python3 -IB stages.py recheck --hepta "$ROOT"`. The staged
schema explicitly opts into the new ABI. Its report still records the
old single-stage result. The proposed variant applies only to the
selected numerator and exact batch. No deployment or adoption follows.

Two independent checks are optional.

* `python3 -IB check_stage_objects.py --hepta "$ROOT"` uses the existing
  Z3 4.15.4 environment and Hepta's supplied ARM64 object validator.
  It checks both new leaves individually on macOS ARM64 and Android
  ARM64 under the model in OBJECTS.md. It does not verify the host
  wiring, linked binaries or a device.
* `python3 -IB run_linux.py --hepta "$ROOT"` is the sole native execution
  entry in this experiment. It requires an authorized Linux x86-64 LP64
  development environment with GNU ld and an executable temporary
  directory. It calls Hepta's public `build_core` to link five pinned
  HIA sources in a fresh private directory. It compares source, Core,
  text, object and library identities and calls only the fixed scalar
  signatures. The extended check includes all 65,536 opacity/background
  pairs with varying RGB and one representative u32 for each of 66,048
  high-byte/quotient pairs. The 465,938 native calls include repeated
  intermediate stages and the reference finish. This checks Linux
  execution only and makes no performance claim.

The portable routes remain six public object backends and the existing
experimental Windows x64 writer. Windows ARM64, universal installation,
device discovery and application delivery are outside this check.
The two extra calls and byte wiring have real overhead. A change in
instruction bytes alone cannot establish end-to-end performance.

## Recorded run

[Staged interpreter and byte domain](stages.json) and [Linux replay](run_linux.json)
both reproduce the 22,868-byte transcript. [ARM64 checks](stage_objects.json)
cover four supplied objects with Z3 4.15.4. The arithmetic factoring
covers all 32-bit input values. Only the stated cases were executed
through the five Linux functions.
