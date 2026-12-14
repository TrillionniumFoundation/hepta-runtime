# Current Runtime tool-schema HIA core

The retained schema package predates five current Runtime schema changes. This
component implements the current eleven input and output contracts as seven
HIA programs, while preserving the original package and public service.

## Composition and semantics

The programs are input_io (input roles 1–5), input_control (input roles 6–11),
response (outputs other than verify and emit), emit, verify_base, verify_typed,
and verify_legacy. Full verify acceptance requires **all three verify programs
to return zero on exactly the same input**. Either conditional branch alone
does not qualify the complete result.

The fixed catalog implementation includes Rust's strict end-anchored ASCII
patterns, unsigned decimal u64 bound, conditional else clauses, null constants,
and the canonical 512 KiB serialized input bound. Strings are measured in UTF-8
with serde escaping. Accepted input numbers are explicitly bounded nonnegative
integers or finite integral floats in the pinned catalog's 0..100000000 domain.
No input object permits arbitrary additional properties.

The private JSON decoder rejects duplicate decoded keys and non-scalar Unicode.
Complete serde_json deserialization behavior and original diagnostic text are
not qualified. Private capacity/limit refusals must not be treated as an original
schema rejection. The input/source bound of the private decoder is 8 MiB.

## Actual verification

The full unchanged original Rust module, tests, catalog and scoped-proof fixture
are retained with a locked dependency project. All 16 original tests passed.
The original oracle executed 914 distinct (tool, direction, raw JSON) requests:
106 accepted, four rejected during deserialization.

The final v4 run completed 1069 actual native calls and 1069 fresh independent
VM calls. All 914 original corpus rows completed, including 908 direct original
schema-predicate comparisons; the strict JSON and deserializer boundaries are
reported separately. Ten private lexical-bound controls, six ABI controls and
three byte-restored buffer steps also completed. The full report hash and
per-profile counts appear in receipts/summary.json. Each successful
native observation compares the return value, complete output, complete
workspace and readonly input against a fresh independent VM. Corpus comparisons,
private ABI controls and byte-restored buffer sequences are separately labelled.
The full report is preserved as deterministic gzip, with its exact expanded
identity recorded. No same-physical-allocation reuse is claimed.

Seven HIA programs were compiled with the fixed development B3 compiler:
646696 bytes, SHA256
6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3.
Every program fits the unchanged 128-function, 1536-block, 8192-operation limits,
256 blocks per function and 16 parameters per block. This observation does not
qualify a selected installed/default compiler or production loader.

Three earlier attempts remain explicitly failed. The first made 390 equal
native/VM calls before a legitimate 2587-byte verification fixture needed a
16384-byte duplicate-key table, exceeding the development caller's fixed
8192-byte reservation. The second made 1041 equal native/VM calls before the
independent VM exhausted its 64-million-step observation budget. The third
retained those 1041 calls, then the existing native observer refused the
caller's 2 MiB duplicate-key-table buffer before executing that application
call. That observer's 1 MiB output cap has not been raised.

The current v10a HIA sources add a lexical node upper-bound scan before the
unchanged strict parser. It counts each opening string quote and each
non-whitespace byte outside strings, respecting quote and escape state. Each
valid JSON node contributes at least one such unit. If the actual node count
is N and this count is B, then B >= N; capping both at the unchanged 262144-node
limit preserves min(B,262144) >= min(N,262144). The duplicate-key table can
therefore use the smaller proved bound without reserving space for every
escaped byte in a long string. This is a memory reservation bound, not a JSON
validator: the original strict decoder still decides syntax, duplicate keys,
Unicode validity, depth and resource limits. Invalid-input refusal ordering
is private and is not asserted to match serde_json.

All seven HIA programs and their native images changed for v10a, and the
complete corpus is repeated against those new identities. No v9 application
qualification is transferred. Ten additional valid-array controls exercise
empty strings, quotes, backslashes, escaped characters and nested objects;
they must finish JSON decoding and reach the expected object-schema refusal.
The bounded development VM budget is 256 million steps. Compiler limits, the
existing native observer, its 10-second CPU limit, its 1 MiB output cap and its
16 MiB workspace cap remain unchanged.

The first v10 author invocation used a nonexistent catalog path and failed
before generating any source. The v10a invocation uses the exact pinned
original-v2 Rust source mirror; the author script is unchanged between those
two invocations.

## Reproduction

author.py accepts --hepta, --runtime and an absent --output directory, and
requires the exact pinned catalog and producer inputs. build.py accepts those
generated sources, the fixed compiler and an absent output directory.
corpus.py generates the original requests. reference/original-rust retains the
full original module, tests, fixture, wrapper and Cargo.lock. The wrapper
projects only the original 8 MiB wire-size constant; it starts no public tool.

qualify.py takes --hepta, --build, --requests, --original, --original-receipt,
--probe and an absent --output directory. The existing 6809-byte pure-data
native observer is a pinned external input. Use isolated Python with -I -B and
without optimized mode. Decompress the .gz receipts before passing them as
requests/original input files, verifying their expanded hashes in summary.json.

## Remaining integration

Development Python dispatch across the seven cores remains. There is no public
route registration, native error-text bridge, complete transitive dependency
seal, installed/default qualification, production activation, full Runtime
replacement or legacy retirement. The eventual native owner must conjunct the
three verify programs. Historical schemas, the Rust service and default
behavior remain in place until the complete native replacement qualifies.
