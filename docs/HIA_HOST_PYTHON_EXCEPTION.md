# Native Python exception formatting

This private pure HIA component produces complete Python OSError,
TimeoutExpired, UnicodeDecodeError and UnicodeEncodeError strings. It also
provides the complete Linux C-locale error-message table used by the original
environment. The actual original CPython 3.14.4 comparisons pass 148,040 cases.
This qualifies formatting and the explicit Linux message profile. Live command
failure origins, complete hardware/network helpers and public Host integration
are separate gates.

## Complete private protocol

HPYERQ01 has a 128-byte little-endian header: magic, version 1, kind, a, b,
n1, n2, n3, start, end, then six zero words. Every payload length is exact.
The HGRWS002 protocol requests complete output or workspace growth. Work
requires 32,768 bytes. HPYERS01 has a 32-byte header containing magic,
version 1, complete payload length and zero, followed by the complete
UTF-8-with-surrogatepass exception string.

Kind 1 formats OSError. The errno in a is in 0..4095; b is 0, 1 or 3 for
no filename, one filename, or two filenames. The payload is the complete
message, filename and second filename with lengths n1, n2 and n3.
Absent filenames have zero length, and start/end are zero. Filename quoting
uses the frozen complete Python repr implementation, including isolated
surrogates and nonprintable Unicode characters. The message itself is not
quoted or truncated.

Kind 2 formats TimeoutExpired for an argv list. The a word is an integer
timeout when b is zero and binary64 bits when b is one. Integer and positive
binary64 values from zero through 300 are supported; negative values,
negative zero, infinities and NaNs are refused in this profile. n1 is the
complete argv blob size, n2 the argument count, and n3/start/end are zero.
Each argv string is a length word followed by its complete UTF-8 surrogatepass
bytes. The original list/string repr and Python float spelling are retained.

Kind 3 formats UnicodeDecodeError. The a/b words are zero; n1 describes the
complete original raw byte string, n2 the encoding name and n3 the reason.
The start/end interval is a nonempty half-open range of original raw bytes.
The string retains the original singular/plural wording, byte hexadecimal
spelling, original positions, and unquoted encoding/reason values.

Kind 4 formats UnicodeEncodeError with the same field layout. The original
string is UTF-8 surrogatepass and start/end are codepoint positions. The
complete string is validated before the original one-character x/u/U escape
or multiple-character position range is rendered.

Kind 5 performs fixed Linux C-locale strerror lookup. The frame is exactly
128 bytes, a is errno 0..4095, b is profile 1, and all lengths/positions are
zero. Its 132 known messages through errno 133 and all unknown-error spellings
match actual GNU libc 2.43 with LC_MESSAGES equal to C. This does not assert
other libc versions, message locales or macOS tables are equivalent.

## Construction and retained evidence

The author imports complete frozen Python repr and Python JSON functions
using exact relocation inverses, selecting the full transitive closure for
this component. Original dependency sources remain unchanged. The Unicode
classification data is rebuilt before each rendering pass because the
original float formatter uses overlapping scratch space. Errno table writes
are split into small functions to retain the strict per-function SSA limit.

The component contains 75 functions, 541 blocks and 6,616 operations.
The compiler remains d3e2c90173cf733e42b299d0c4274df4b593a12f,
with unchanged function, block, operation, SSA and batch-plan.v1 limits.
All production formatting and error-message lookup are HIA. Python authors
and original-reference tests are development tools.

## Actual original-reference qualification

The full final gate passes 148,040 original results and 156,818 native calls.
Every native call is independently replayed with its complete input, output,
workspace, before/after buffers and guard regions. It covers 8,778 complete
growth events, 169 malformed controls and nine capacity controls.

The gate includes every errno in 0..4095 with all three filename modes,
every integer timeout in 0..300, positive binary64 exponent/mantissa boundaries
and 8,192 deterministic random timeout values, complete original argv list
quoting, all 65,536 two-byte sequences under both UTF-8 and ASCII decode
behavior, every Unicode representation range boundary, every isolated
surrogate, and whole-Unicode strings containing all 1,114,112 codepoints.
Encoding and reason attributes include NULs and isolated surrogates.

Complete inputs at 8 MiB minus one, exactly 8 MiB, 8 MiB plus one and
16 MiB plus one exercise OS messages and filenames, argv, and original
Unicode error positions. The largest multi-filename frame is about 48 MiB
and its complete escaped result about 96 MiB. Nothing is reduced to prefixes.
All 4,096 Linux errno messages are independently compared with actual
os.strerror in the original C-locale environment.

The earlier four-kind gate remains preserved with its 143,944 original
results and 152,479 full replays. The final Linux-table successor retains
that complete case domain and adds all 4,096 original errno lookups.
CPython exception, subprocess and child-launch C sources and complete
original errno observations are preserved with their full hashes.

## Normal build

Run authoring/host_inspection/build_python_exception_native.py with
--runtime, --hepta and --output. It rebuilds all retained observation, locale,
glob, Python JSON and repr dependencies, independently regenerates this
component and its composition, and compiles the native image. The complete
normal closure contains twenty-one HIA modules and five mechanical boundaries.
All current source bytes, modes, inodes and modification times are compared
before and after the normal build.
