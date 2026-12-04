# Hardware binary64 semantics in HIA

This independent HIA component implements the original hardware helper's
`float(raw) / scale` and Python-compatible shortest decimal representation.
It uses integer arithmetic only. It does not depend on a runtime interpreter,
Rust, libc, a dynamic loader, a subprocess or host floating-point instructions.
Python authors the HIA source and serves as the unchanged reference oracle in
the controls; it is not part of the native execution path.

The complete shipped source is `native/host_binary64_number.hepta`.
`REPRODUCTION.json` retains the original author receipt with complete hashes
and inverse-AST proofs for the unchanged scalar helpers. The actual module
has 34 functions, 499 blocks and 2,033 operations. The compiler limits remain
128 functions, 1,536 blocks and 8,192 operations.

## Input and output

The input is `HNFQ0001`, then three little-endian u64 words: scale, raw byte
length, zero; complete raw bytes follow. Accepted scales are exactly 1, 1,000
and 1,000,000, matching the original hardware uses. Raw input is bounded by
the independent collector's 8 MiB file buffer. This component does not claim
the full public hardware resource domain.

The response is `HNFR0001`, then three u64 words: status, complete binary64
bits, decimal-text length; decimal text follows. Status zero means the
original conversion is unavailable and corresponds to JSON null. Status one
means a finite value, including signed zero. Status two means nonfinite.
Nonfinite values are preserved as a distinct failure condition: the hardware
renderer must refuse the complete JSON result, as the original strict JSON
reader refuses Python's NaN/Infinity output. A nonfinite sensor must not be
silently replaced with an unavailable value.

The native image accepts only this bounded byte protocol and writes its
complete result. It performs no file, process, network or signal operation.

## Numeric and text rules

The parser implements Unicode whitespace stripping, Unicode decimal digits,
the original decimal/exponent/underscore grammar, signed zero and the
case-insensitive nonfinite spellings. The 76 decimal ranges in
`unicode-decimal-16.0.0.json` were read from the exact CPython 3.14.4 / Unicode
16.0.0 reference used by the actual controls. Invalid UTF-8 remains invalid
numeric input after the original replacement-and-strip behavior.

Decimal-to-binary conversion computes the rational value with bounded big
integers and rounds to nearest, ties to even. Division by the integer scale
then rounds the already converted binary64 value again. Combining those two
steps into one rational division would change the original behavior.

At most 1,200 significant decimal digits are retained, with a nonzero sticky
bit for omitted digits. Every binary64 rounding boundary is a terminating
decimal with fewer than 1,200 significant digits: it is an integer of at most
54 bits times a power of two, whose exponent is no smaller than -1075. The
finite upper bound has fewer than 310 integer decimal digits. Consequently
an omitted tail can affect rounding only at a boundary
already represented by the retained prefix; the sticky bit resolves that
case. Finite-range conversion uses 160 little-endian 32-bit limbs. Exponent
saturation occurs beyond the entire admitted input length, so it cannot turn
a compensated finite exponent into an overflow or underflow.

Formatting first derives the exact decimal expansion of the binary64 value.
It checks the closest decimal candidates with one through seventeen
significant digits using the same exact binary64 parser. The first successful
round trip is formatted with the original fixed/scientific thresholds,
exponent signs and padding, decimal suffix and signed-zero rule. The controls
compare both every bit of the result and every byte of the decimal text.

## Build and actual controls

The build admits the original D2c source, current compiler profile, cold
receipt and complete native image. It reuses that existing qualified compiler
and does not start another cold build.

```sh
python3.14 -I -S -B authoring/host_status_number/build.py \
  --profile-root "$profile_root" --hepta "$hepta_source" \
  --cold-receipt "$cold_receipt" --output "$new_empty_output"

python3.14 -I -S -B tests/hia_native/host_binary64_number.py \
  --native-observer tests/hia_native/host_hardware_linux.py \
  --reference-source "$original_inspect_rs" \
  --build-receipt "$build_receipt" --build-sha256 "$build_sha256" \
  --source-root "$source_root" --elf-sha256 "$elf_sha256" \
  --output "$new_native_evidence"
```

The controls load the unchanged `read` and `number` function bodies from the
complete, hash-bound original `inspect.rs` hardware block and call them on
real private files. That reference scope is explicit; it is not a pass of the
complete hardware helper. The numerical cases include normal and subnormal
boundaries, exact midpoint and long-tail cases, all Unicode decimal ranges,
fixed-seed binary64 samples, nonfinite values, syntax failures and malformed
protocol requests.

All 1,426 actual native controls passed. Every child is created by the
observer and its complete executed ELF is read through verified procfs at
the initial exec trap, then matched to the original producer. Syscall traces
admit only stdin, stdout and exit. Original source, manifest, admission and
ELF identities are checked again at the end. The original 20-second
per-invocation boundary is unchanged.

The complete qualification pins and execution scope are recorded in
`tests/data/hia_host_status_linux/number-milestone-20261204.json`.
JSON schema rendering, configured-host execution, Darwin, public route
composition, installed-package acceptance and the complete runtime remain
outside this numerical component's qualification.
