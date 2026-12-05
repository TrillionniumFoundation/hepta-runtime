# Native Python JSON observations

The native HIA component preserves the JSON conversion used by the original
network helper: load the complete already decoded and stripped Python string,
then render the resulting value with `json.dumps(value, sort_keys=True)`.
A load exception selects the complete original string as the fallback value.
This component is a private dependency; its qualification does not activate
the public Host route or qualify the complete network or hardware helper.

## Private protocol

HPJSRQ01 has a 64-byte little-endian header:

| Offset | Value |
| --- | --- |
| 0 | HPJSRQ01 |
| 8 | Version 1 |
| 16 | Python integer digit limit: zero, or 640 through 2,147,483,647 |
| 24 | Explicit parse container budget |
| 32 | Explicit encode container budget |
| 40 | Complete following input length |
| 48, 56 | Zero |

Both budgets range from zero through 2,147,483,647. The payload is UTF-8
with surrogatepass, which represents the complete Python string, including
isolated surrogate codepoints. Invalid UTF-8 encodings outside that protocol
are refused. The startup resolver supplies the integer digit limit; the
component does not assume that every process uses the default 4,300.

HPJSRS01 has a 64-byte header: magic, version 1, status, payload byte length,
parsed node count for status zero, then three zero words. It carries the
complete ASCII JSON fragment. Status zero is a parsed and encoded value;
status one is the original load-failure fallback string; status two is an
exhausted explicit encoder container budget, with no fragment. HGRWS002/32
requests complete workspace or output growth. No payload prefix is substituted
for the complete result.

The separate HPJFRQ01/32 request contains binary64 bits and two zero words.
HPJFRS01/32 returns version 1, payload length and zero, followed by the exact
Python JSON float representation. All bit patterns are admitted, including
both infinities, NaNs and negative zero.

## Semantics and retained source

The parser is composed from the complete transitive Bellman JSON parser
functions. Explicit derivations admit Python's unordered and duplicate object
keys, NaN and Infinity, and isolated escaped or literal surrogate codepoints.
Every original imported function and every derived predecessor function has
an explicit inverse. The final object sort is stable; the final duplicate
wins. Numbers in overwritten members are still validated before discarding
them, as in the actual original parser.

Integer lexemes retain arbitrary precision and normalize negative zero.
The configured integer digit limit also applies to overwritten values.
Float parsing and shortest-digit conversion use the complete retained native
numeric dependency. Python-specific rendering preserves negative zero,
nonfinite values, exponent signs and two-digit minimum exponents, the
-4/16 scientific-notation thresholds, and the .0 suffix for integral floats.

Strings use Python's ASCII escaping, short control escapes, lowercase hex,
surrogate pairs for supplementary characters, and preserved isolated
surrogates. Object keys are sorted by decoded Unicode codepoints.
The serde RawValue private key has no special meaning to this parser.

The first native candidate incorrectly retained a key-order check in the
derived value function. The whole failing input, output, workspace and
original candidate source are retained outside the production source tree.
The final author redirects that derived call as well as calls in imported
functions. Both complete original comparison gates pass on the same corrected
native image.

## Complete qualification

The actual CPython 3.14.4 JSON gate passes 10,248 inputs: 5,819 parsed values,
1,924 original exception/fallback strings and 2,505 malformed private UTF-8
controls. It executes 17,589 native calls, including 7,341 growth events,
and independently replays every complete input, output and workspace buffer.

Coverage includes the retained complete JSON and RawValue corpora, integer
limit boundaries for 640, 4,300, 10,000 and unlimited mode, 100,000-digit
integers, float lexemes exceeding integer limits, discarded duplicate values,
deep arrays and objects through 10,000 levels, all 1,114,112 Unicode
codepoints in escaped, raw-surrogatepass and fallback strings, stable sorting
of thousands of duplicate Unicode keys, and whole strings and fallback
payloads at 8 MiB minus one, exactly 8 MiB, 8 MiB plus one and 16 MiB plus one.

The scalar gate compares 75,778 binary64 bit patterns with actual Python
JSON output. It spans all exponent fields and edge mantissas, both signs,
deterministic random values and threshold neighborhoods. All 77,827 complete
native calls are independently replayed, including 2,049 growth events.

A separate 1,208-case private-budget gate covers arrays, objects, mixed
containers and discarded deep duplicate values. It verifies independent
parse and encode outcomes, 1,566 growth events and all 2,774 complete
three-buffer replays. These are protocol budget controls, not a replacement
for actual CPython hardware-stack qualification.

## Reproducible build and remaining integration

Run authoring/host_inspection/build_python_json_native.py with --runtime,
--hepta and --output. It rebuilds the retained observation, locale and glob
closure, all five mechanical boundaries, and this new pure component: nineteen
native modules in total. It independently reproduces the complete authored
source and composition and verifies that all source bytes, modes, inodes and
modification times remain unchanged.

Compiler d3e2c90173cf733e42b299d0c4274df4b593a12f and its original function,
block, operation and buffer limits remain unchanged. The component has
63 functions, 996 blocks and 4,103 operations.

The original CPython C implementation uses hardware-stack guards, separately
from sys.getrecursionlimit(). Actual fresh-process observations on the
qualification host show that 40,000-level JSON objects can load while their
sorted encoding raises RecursionError, and that 80,000-level loads also fail.
Array and mixed-container encoding have different stack use. The explicit
private budgets do not yet derive these hardware-stack boundaries. Actual
whole-helper stack admission, startup selection, the full command error
surface, streaming memory behavior for extremely large duplicate objects,
native remote deployment and complete public Host acceptance remain explicit
integration obligations. Development Python authors and original-reference
tests are qualification tools and are not production fallbacks.
