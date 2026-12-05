# Native Python string representation

This pure native HIA component produces the complete Python `repr(str)`
representation needed by exception formatting and command argument lists.
It has passed actual CPython 3.14.4 comparisons across the entire Unicode
codepoint domain. It is a private dependency; complete command exception
mapping and public Host integration remain separate work.

## Private protocol

The 32-byte HPRPRQ01 header contains little-endian magic, version 1, complete
payload length and zero. The following payload is UTF-8 with surrogatepass,
so isolated Python surrogate codepoints are represented without loss.

HPRPRS01/32 contains magic, version 1, complete result length and zero,
followed by the complete UTF-8 Python string representation, including its
outer quotes. Invalid UTF-8, malformed framing and nonzero reserved words
are refused. HGRWS002 requests full workspace or output growth.

The implementation chooses double quotes exactly when the original string
contains a single quote and no double quote. Otherwise it chooses single
quotes. It escapes the selected quote, backslash, tab, newline and carriage
return as Python does. Other nonprintable codepoints use lowercase hexadecimal
with the original two-, four- or eight-digit x/u/U spelling. Printable
non-ASCII codepoints are retained as UTF-8.

## Original Unicode data and native construction

The frozen Unicode 16.0.0 table contains all 737 nonprintable ranges.
Its data was obtained from the actual original `str.isprintable()` for every
one of the 1,114,112 codepoints and independently compared with the Unicode
general-category policy. The complete bitmap and data identity are retained.
No sampled classification or ASCII-only replacement is used.

The native author imports the complete original surrogatepass decoder and
its byte-access helpers from the frozen Python JSON native component. Every
imported function has an exact inverse. The range data is filled by sixteen
small HIA functions and queried by a binary search.

The initial one-function constant table exceeded the unchanged strict
compiler's 2,048 SSA-variable limit per function. The complete failed source
and compiler result are retained. Splitting the same complete data into
48-range functions resolves that limit without changing the compiler or
omitting any ranges. The final component has 29 functions, 106 blocks and
2,776 operations.

## Complete qualification

The actual original-reference gate passes 30,594 cases and 32,408 complete
native calls. Every call is independently replayed with its entire input,
output, workspace and guard regions. The gate exercises 1,814 complete growth
events, 176 malformed cases and nine short-capacity controls.

Three whole-Unicode strings cover every codepoint with the original quote
choices. Further cases cover all range boundaries, every isolated surrogate,
all Latin-1 characters, four quote contexts, 8,192 deterministic random
strings, and complete ordinary and escaped strings at 8 MiB minus one,
exactly 8 MiB, 8 MiB plus one and 16 MiB plus one. The largest escaped
payload is compared in full. Output tails and all input bytes are preserved.

## Normal build

Run authoring/host_inspection/build_python_repr_native.py with --runtime,
--hepta and --output. It independently regenerates the complete source and
composition, builds the retained observation, locale, glob and Python JSON
dependencies, and compiles this component. The normal closure contains
twenty HIA modules and the original five mechanical boundaries.

Compiler d3e2c90173cf733e42b299d0c4274df4b593a12f and its original limits
remain unchanged. All repository source bytes, modes, inodes and modification
times are checked before and after the normal build. Python authoring and
reference tests are development tools and are not production fallbacks.
