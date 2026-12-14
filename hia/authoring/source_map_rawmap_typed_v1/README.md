# RawMap typed admission (private HIA source candidate)

This independent component implements the original source-map parser's typed
JSON admission for its closed `RawMap`, `Section`, and `Offset` types. It
produces a checked tree arena for a later source-map controller. It does not
register a public tool route, perform source-map semantic decoding, or establish
whole-runtime replacement eligibility.

## Fixed inputs

| Input | Identity |
| --- | --- |
| Runtime audit base | `199cd498309fceed40f11e4ea2844e5e32463a8a` |
| Original Rust behavior | `8da8ca25a59c186c155d9456ae17bd3836e53dd5` |
| Current typed lexical core | `35e3b15dae17c49ac765f557ccfb79d406467b49` |
| Typed lexical core SHA256 | `a78964aa97e7e8daf655014dc271d22c1fa9a4d863587ccb95fb001bc0bc5cc1` |
| Hepta source / portable VM | `09b54a915d22d268cb8912600b91783923da9c87` |
| Generated HIA SHA256 | `7f5f7947f5180f3783171d5575318f6530ff80ec48520145fc77f3f1eab29aa2` |

The author verifies 45 exact Hepta input files before and after generation.
The current lexical core is read-only. Fourteen lexical functions are imported
with inverse-AST equality recorded in the composition receipt. The generated
program contains 32 functions, 465 blocks, and 2,108 operations. Authoring and VM
validation use the pinned portable source profile, with no HIA native helper
selection, compiler, loader, or native execution.

## Admission contract

RawMap field order is `version, file, sourceRoot, sources, names, mappings,
sourcesContent, ignoreList, x_google_ignoreList, sections`. Section order is
`offset, map, url`; Offset order is `line, column`. Objects and complete
struct sequences are accepted. Short or extra struct sequences are refused.

| Field | Original Rust type represented |
| --- | --- |
| RawMap.version | u32 |
| RawMap.file, sourceRoot, mappings | Option<String> |
| RawMap.sources, sourcesContent | Option<Vec<Option<String>>> |
| RawMap.names | Option<Vec<String>> |
| RawMap.ignoreList, x_google_ignoreList | Option<Vec<usize>> on the pinned 64-bit original target |
| RawMap.sections | Option<Vec<Section>> |
| Section.offset | Offset |
| Section.map | Option<Box<RawMap>> |
| Section.url | Option<String> |
| Offset.line, column | u32 |

Missing object Options are absent nodes; explicit null is a present node of
type 0. Both normalize to the original Option::None value. The independent
known-key seen mask records even explicit null, so a second occurrence of a
known key is refused before its colon or value is inspected. Escaped recognized
keys participate in the same mask. Unknown keys may repeat and are skipped by
the original audited IgnoredAny lexical path.

Typed strings and outer object keys require valid Unicode scalar values.
Ignored strings retain the original lexical skipping behavior, including
escaped lone surrogates inside ignored values. Ignored numbers are checked
lexically without converting to a finite floating-point number. Nonnegative
integer fields retain u32/u64 bounds; signed negative zero, decimal fractions,
and exponent spellings are not admitted as integers.

The original serde_json initial recursion budget is 128. Its decrement and
zero check admit at most 127 simultaneously open typed object/array containers.
Options and Box add no separate container. The implementation uses an explicit
stack and rejects entry into the 128th typed container. IgnoredAny's separate
lexical stack does not spend this typed budget.

Version 3 validation, source-map semantic depth 8, declaration validation,
section offset rules, mappings decoding, query behavior, filesystem access,
and public JSON response construction belong to later integration. They are
not silently applied before typed admission.

## Private request and response

All words are little-endian u64. A request consists of a 32-byte header followed
by exactly N UTF-8 JSON bytes:

| Offset | Meaning |
| --- | --- |
| 0 | Eight bytes `HSMRJ001` |
| 8 | Version 1 |
| 16 | JSON byte length N, at most 8,388,608 |
| 24 | Reserved, zero |

Invalid raw UTF-8 is a private framing refusal because the original Rust
`from_str` interface starts from an already valid UTF-8 string.

The response has a 96-byte header and, on success, a complete arena:

| Offset | Meaning |
| --- | --- |
| 0 | Eight bytes `HSMRA001` |
| 8 | Version 1 |
| 16 | Status |
| 24 | Private diagnostic code |
| 32 | Private error offset relative to JSON |
| 40 | Type/schema |
| 48 | Field/sequence slot, or u64::MAX |
| 56 | Node count M |
| 64 | Arena byte length |
| 72 | Required output capacity |
| 80 | Required workspace capacity |
| 88 | Reserved, zero |

Status 0 is success; 1 is typed/syntax refusal; 2 requests more workspace;
3 requests more output; 4 is a private framing/UTF-8 refusal; 5 is an internal
resource/invariant refusal. Capacity and VM budget failures are not original
Rust typed rejections. With output shorter than 96 bytes, the function returns
3 and leaves both output and workspace unchanged.

Private diagnostic codes are 1 syntax, 2 type, 3 typed string, 4 integer,
5 known duplicate, 6 missing required field, 7 struct sequence length,
8 typed recursion, 9 end of input, 10 trailing data, 11 private raw UTF-8,
and 128 internal invariant. Exact serde error strings, line/column reporting,
and complete equivalence of all first-error diagnostics are not qualified.
The duplicate-before-colon order is an explicit tested behavior.

Each arena node is eight u64 words (64 bytes): type, parent index, field/array
slot, next sibling, scalar value or child count, first child, string offset,
string length. Missing indexes/offsets use u64::MAX. Nodes precede decoded UTF-8
strings. String offsets are relative to the arena payload beginning at output
offset 96. Encounter order is preserved in child links; object slots retain
their declaration indexes even if input key order differs.

Type tags are null 0, String 1, usize 3, u32 5, RawMap 100, Section 101,
Offset 102, nullable-string vector 201, string vector 202, usize vector 203,
and Section vector 204.

## Workspace separation and two passes

| Byte interval | Use |
| --- | --- |
| [0, 256) | Scalar registers and imported lexical scratch words |
| [256, 8448) | 128 physical typed stack slots, 64 bytes each |
| [8448, 8512) | Decoded known-key buffer; at most 19 bytes copied |
| [8512, 8704) | Three schema records |
| [8768, 9248) | Fifteen field records |
| [9472, 9984) | Fixed field names |
| [10240, 10240 + 2N) | IgnoredAny lexical stack |
| [A, A + 64M) | Node records |
| [A + 64M, A + 64M + L) | Decoded string bytes |

A = align8(10240 + 2N). M is measured node count and L is measured decoded
string byte count. The layout file records the exact initializer writes and
fixed gaps. All fixed regions are disjoint. Each lexical stack frame consumes
an input opening byte, so 2N bounds its two-byte frames. For accepted inputs,
M <= N and L <= N; arithmetic remains within u64.

The first pass validates and measures without materializing arena bytes.
Required workspace is A + 64M + L; required output is 96 + 64M + L.
Both capacities are checked before the second pass writes the arena. The
second pass revalidates the immutable input, checks measured counts, and then
copies the complete arena to output. Error and growth returns do not expose a
partial arena.

These are layout and arithmetic bounds, not a claim of complete execution at
the 8 MiB input maximum. A hypothetical 65N arena is not materialized in the
current evidence.

## Evidence and current qualification

The retained AI395 portable VM run completed with exit 0: 271 typed cases and
18 private protocol/capacity controls, all passing. It included 104 successful
full arena byte comparisons and 167 typed refusals. Every successful case
checked the complete output header, every node/string byte, the output tail,
workspace arena/tail, measure/materialize counts, fixed schema gaps, unused
typed stack, and local loan balance. Error and growth cases checked that no
partial arena was written.

Object and sequence forms admitted depth 127 and refused shapes requiring
typed depths 128, 129, and 130 at the first over-budget container.
IgnoredAny depths 127, 128, 129, 512, and 2000 were accepted while typed depth
remained 1. Coverage also includes full-length struct sequences, absent/null,
nullable vectors, all known duplicate keys before a colon, Unicode, and exact
u64::MAX values.

Observed maxima were 16,408 JSON bytes, 674 nodes, 43,136 arena bytes,
43,232 output bytes, 59,633 workspace bytes, and 5,557,485 VM steps.
These maxima may come from different cases. The actual run allowed 50,000,000
VM steps per invocation, call depth 128, and zero VM-owned heap bytes.
Input, output, and workspace were separate caller-provided external buffers.
The process used CPU quota 100%, a 512 MiB memory limit, a 600-second timeout,
and nice 8. These exact parameters are recorded in
`evidence/vm/EXECUTION_PARAMETERS.json`; no repeat execution was performed to
add this metadata. Observing at most 5,557,485 steps does not relabel the run
as an 8,000,000-step-budget qualification. The over-8-MiB framing refusal
does not establish positive execution or materialization at 8 MiB.

The retained run is durable job `1a274d576b7-10ced-19613`; its authoritative
terminal state is succeeded, exit 0, with complete durable logs. The full
`evidence/vm/results.jsonl` is 360,154 bytes, SHA256
`abca164b03890eb31078d4c42cc2b3ac8827a08ee50dc3090733cf387b30dbb5`.
Its 271 typed rows retain complete normalized accepted values using exact
integer tokens; the last 18 rows record private controls. Full inputs,
qualification, launch/status receipts, and stdout/stderr are retained.

A prior Primary run completed the same 289 cases successfully, but its full
result archive export was interrupted by loss of that environment. Its
immutable completion observation preserves that limitation. The AI395 run
provides the complete reproducible evidence; these are 289 distinct cases,
not two different coverage sets.

The fresh original-Rust differential comparison passed all 271 typed cases:
104 acceptances with complete normalized-value equality and 167 rejections.
Fixture expectation disagreements were zero. The 18 private framing/capacity
controls were excluded from Rust typed-rejection counts. Comparisons used
Python exact integers, including u64::MAX; no IEEE-754 conversion intervened.

The original observer was built offline from the unchanged original Rust
types/functions and a checked 110-package dependency subset of the original
Cargo.lock. Successful build job `1a274d6e7bc-10ced-19640` produced the
37,286,432-byte observer, SHA256
`81f0e1e59fb73572829d9e30d9e54506ade77ac8d5e963e4c476d0068329cb6a`.
Build inputs, complete Cargo command receipts, metadata output, and original
launch request/response are retained in `oracle/` and `evidence/original/`.

The later comparison job `1a274dc5a7e-10ced-196fa` succeeded with exit 0 and
complete durable output. It verified the already completed VM result, corpus,
request-byte hashes, and complete normalized accepted values, then independently
ran the original Rust observer on those same texts. It did not rerun the VM.
The original VM qualification remains unchanged and truthfully states
`original_rust_compared: false` for that earlier operation; the subsequent
comparison receipt records the additional evidence.

`evidence/original/comparison/COMPARISON.json` binds all original requests,
raw stdout, normalized original results, per-case comparisons, the exact
observer binary, its build receipt, and the prior VM evidence. This establishes
bounded differential agreement for the retained corpus. Exact error wording
and an unrestricted input-domain equivalence claim remain outside this result.

The conventional Rust observer appends a private adapter to unchanged original
types and parser files. It does not compile or execute new HIA native code.

No new HIA native compilation or execution, public routing qualification,
semantic source-map controller integration, selected compiler certification,
or whole-runtime replacement claim is included here.

## Reproduction

Use the exact Hepta 09 source tree and the current typed lexical source at
`hia/authoring/current_runtime_config_host_v1/generated-v1/json.hepta`
from the fixed typed-core revision. Each output path must be new.

```sh
python -I -B author_rawmap.py --hepta /absolute/pinned-Hepta-09 --typed-core /absolute/pinned-current-json.hepta --output /absolute/new-generated
python -I -B qualify_vm.py --hepta /absolute/pinned-Hepta-09 --generated /absolute/new-generated --output /absolute/new-vm-evidence
```

These commands author source and run the independent portable VM. They do not
perform native HIA compilation or execution. The source and VM commands reject
native selector environment variables instead of changing them.

For the original Rust typed observer, use its explicit offline
builder with the pinned complete original source set and Cargo cache. Choose
an output directory outside the adapter input directory and any enclosing
Cargo package. Cargo inspects enclosing manifests; a nested output beneath
the adapter's Cargo.toml is not an isolated build root. Root's successful
original observer output is a sibling `original-build-v3` directory. Original
Rust differential receipts are separate from the source/VM qualification.

The retained `oracle/replay_typed_reference.py` intentionally binds the exact
successful historical build and actual VM artifacts by SHA256. Its receipts
describe that observed run. A different observer build or VM run requires its
own explicit input identities and new receipts; historical receipts are never
rewritten to describe a later execution.
