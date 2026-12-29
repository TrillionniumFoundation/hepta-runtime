# Reviewing a context-specific HIA grayscale blend

This offline experiment checks a common HIA source against the existing
object producers, with a second HIA source for fully opaque batches.
An agent can ask which source has a smaller instruction footprint on
every requested target, retrieve the interpreter values and recheck the
response against the exact batch. All proposals are advisory.

## Exact interface

One pixel is `[red, green, blue, background, alpha]`. Each element must
be an integer from 0 through 255. The caller widens these values to u32.
This is an explicit input condition of both `gray_num` functions.
The CLI enforces it. A direct ABI caller must separately enforce it.

`blend.hepta` returns the exact integer numerator

```
L = 77*red + 150*green + 29*blue
N = alpha*L + (255-alpha)*256*background
```

The grayscale value before rounding is `N / 65280`. These are fixed
integer weights on the supplied channels. No color profile or gamma
conversion is implied. The CLI checks the Core arithmetic by expanding
the operations into integer polynomials and bounding the intermediate
values. Both numerators stay in unsigned 32-bit range on the admitted
domain. Since the weights sum to 256, the blended numerator is at most
16,646,400. The interval bound on the last addition is looser because
it ignores the relationship between alpha and its complement.

`opaque.hepta` has the same signature and export. When alpha is 255 the
polynomial reduces to `19635*red + 38250*green + 7395*blue`. These
are alternative implementations of one function. A single translucent
pixel keeps the entire batch on the general source. For example, black
over white with alpha zero returns 16,646,400 in the general version
and zero in the specialized version. The latter would be incorrect.

`gray8.hepta` is a separate finishing function. It clamps the unsigned
numerator before adding 32,640, divides by 65,280 with checked arithmetic
and narrows to u8 with a checked cast. Ties round up. This gives a
fully specified second HIA stage wherever the required operators exist.

## Scope by target

| Producer at Hepta a3b05d1 | Both numerator variants | Byte finish |
| --- | --- | --- |
| Linux x86-64 direct | ELF64 | ELF64 |
| Linux AArch64 direct | ELF64 | ELF64 |
| Android ARM64 hosted | ELF64 | Refused |
| macOS ARM64 hosted | Mach-O | Refused |
| iOS ARM64 device hosted | Mach-O | Refused |
| iOS ARM64 simulator hosted | Mach-O | Refused |
| Windows x64 experimental | COFF | Refused |

The six public backend names and target labels come from
`hepta.hia_core_api.build_profiles`. The seventh producer is the
existing `experiments.hia_scalar_windows.scalar_coff` emitter. The
portable numerator uses one straight-line block, constants and wrapping
unsigned addition, subtraction and multiplication. The five limited
profiles require an effect-free leaf. The checked finish exceeds that
interface. Windows ARM64's separate u8 fold kit has no matching u32
route here.

## Local replay

Use a trusted existing Hepta checkout at
`a3b05d17d91020620cb13b0b07c62a414d56752e`, its Python dependencies,
and a clean environment without `HEPTA_*` variables. In this directory
run

```sh
python3 -IB pixels.py trial --hepta "$ROOT"
python3 -IB pixels.py describe --hepta "$ROOT"
```

The driver checks twelve direct project inputs plus the source and Core
hashes of all three HIA files. It checks a v2 to canonical v1 round trip,
re-emits every accepted object twice, compares the bytes and checks the
symbol inventory. Linux objects may import `abort` for backend trap
paths. Repeated emission and object inspection do not establish
correctness of native code.

The trial covers 128 general pixels, their opaque variants, the
thresholds on either side of every half-step, endpoints and saturation.
It checks the five producer refusals, mixed-alpha fallback, disabled
review, stale and rehashed results and malformed requests.

## Using the review

Choose a query from `describe` under `examples`. Pass the whole query as
JSON on standard input to `python3 -IB pixels.py plan --hepta "$ROOT"`.
Preserve the schema and manifest identity. Select an exact set of
distinct target triples from `catalog.targets`. Supply 1 to 128 pixels
in order. The input limit for either request or replay pair is 64 KiB.

* `goal = "numerator"` requires a numerator object on every target.
* `goal = "gray8"` requires both objects on every target. An incomplete
  set yields `retain`, without partial assignments or pixel results.
* `review_opaque = true` permits the opaque proposal only if every alpha
  is 255 and every selected emitter produces strictly fewer text bytes.
  Otherwise the general source remains the baseline.

The returned `values` are Hepta interpreter results. A reduction in text
bytes is a size observation only. The driver measures no execution
speed, adaptation cost or net savings. It does not run, link, publish,
install or send the generated code. None of these observations transfer
device evidence from other workloads.

To check a proposal, pass `{"request": ..., "report": ...}` on standard
input to `python3 -IB pixels.py recheck --hepta "$ROOT"`. The driver
recomputes the report from the source and supplied batch. It never
adopts a proposed rewrite or registers tools with a live service.

[Linux observation](result.json) includes both round trips for 16 objects,
128 mixed examples, 128 opaque examples and 769 quantization boundary
inputs. See [OBJECTS.md](OBJECTS.md) for separate checks of supplied ARM64
objects under their own Core specifications.

[STAGES.md](STAGES.md) adds a separate two-function quantization contract,
an explicit byte projection, four more supplied-object checks and a Linux-only
native replay. The original single-function input and refusals remain here.
