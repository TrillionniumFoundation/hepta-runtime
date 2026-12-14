# Native HIA source-map core

Nine native HIA components implement the original Runtime source-map algorithms
from commit `8da8ca25a59c186c155d9456ae17bd3836e53dd5`.

| Component | Native calls | Retained complete native/VM buffer comparisons | Original Rust requests |
| --- | ---: | ---: | ---: |
| content: UTF-16 line index and offsets | 288 | 287 | 261 |
| mappings: VLQ, coordinate state and stable sorting | 653 | 646 | 214 |
| query: sorted-row position lookup | 285 queries + 12 stable-sort calls | 289 | 266 |
| request: typed validation and map/profile SHA-256 identity | 310 | 306 | 273 |
| worker JSON: raw typed request framing | 395 | 389 | 323 |
| admission v4: regular-map JSON, declarations and embedded metrics | 305 admissions + 36 downstream calls | 307 | 319 |
| report: canonical regular-map JSON, pagination and response quota | 175 reports + 175 upstream calls | 169 | 29 references + 1 quota calibration |
| indexed: complete JSON, section DFS, VLQ flattening and stable mappings | 460 | 398 | 439 |
| indexed report: kind-1 SMIX records, section-aware JSON and response quota | 214 reports + 109 upstream calls | 206 | 40 references + 1 quota calibration |

The query gate includes 48 native sort-to-query byte transfers and eight complete
199,999/200,000-row input tables. The nine current component gates total 3,417 native calls and 2,997 retained complete
native/VM buffer comparisons. The first five gates include 54 large controls
without VM comparisons; the report gate adds six large controls and 175
upstream native observations. The indexed gate adds 62 large/deep cases without
VM comparisons; the indexed-report gate adds eight native-only report cases. Counts distinguish fresh Rust calls from reused
original reference bytes.

## VM budget scope

The comparison counts above record completed buffer comparisons under each
retained harness. They are not a uniform claim of admission through the official
10,000,000-step execution ledger. A subsequent harness audit identified these
historical settings across the eight earlier component harnesses:

| Retained harness | Complete comparisons | Step ceiling | VM memory ceiling | Original ledger report |
| --- | ---: | ---: | ---: | --- |
| content | 287 | 12,000,000 | 24 MiB | not called |
| mappings | 646 | 20,000,000 | 64 MiB | not called |
| query | 289 | 20,000,000 | 64 MiB | not called |
| request | 306 | 12,000,000 | 24 MiB | not called |
| admission v4 | 307 | 30,000,000 | 96 MiB | not called |
| regular report | 169 | 12,000,000 | 96 MiB | not called |
| indexed decoder | 398 | 60,000,000 | 160 MiB | not called |
| indexed report | 206 | 12,000,000 | 96 MiB | not called |

The original harness sources and observations remain unchanged. Strict-budget
requalification is separate work and must record completed cases, budget stops,
and original-ledger results separately. Native execution and actual Rust
reference observations are unaffected by this distinction. The new regular
orchestration gate below already uses the official 10,000,000-step,
128-MiB limits and unchanged ledger validator; its budget stop is explicitly
excluded from completed comparisons.

### Completed strict requalification

[The separate report ledger supplement](strict-vm-ledger/reports/README.md)
replays the retained native buffers with exactly 10,000,000 steps, 128 MiB and
the unchanged official ledger validator:

| Component | Candidates | Complete buffer comparisons with original ledger | Budget stops |
| --- | ---: | ---: | ---: |
| regular report | 169 | 169 | 0 |
| indexed report | 206 | 205 | 1: `query-256` |

All 375 per-case ledgers are retained. The indexed stop at step 10,000,001 is
excluded from completed comparisons; its partial buffers remain available. A
fresh replay from the published native archives reproduced every case ledger.
This supplement makes zero native or Rust calls, changes no HIA source/image,
and does not add new semantic cases to the historical counts. The other five foundational component gates are covered by the separate
[core ledger supplement](strict-vm-ledger/core/README.md): content 287/287,
mappings 646/646, query 289/289, request 306/306 and admission v4 307/307.
All **1,835** candidates complete within the original limits, and a fresh
portable replay reproduces every per-case ledger. [The indexed decoder ledger supplement](strict-vm-ledger/indexed/README.md)
also completes all **398/398** retained cases under the same original limits,
with every complete input/output/workspace buffer and all 398 ledger files
checked against the original observations. It scans the complete fixed native
archive and changes no implementation or historical receipt.

All three supplements cover the **2,608** historical candidates with
**2,607 complete strict-ledger comparisons** and one indexed-report budget
stop. These replay counts add zero native or Rust calls. WorkerRequest JSON uses the
original limits and ledger from its first gate, adding 389 completed cases.
Across nine components, 2,996 of 2,997 VM candidates complete with the strict
ledger; the indexed-report budget stop remains excluded.

The algorithms execute in HIA machine images. Python is used for authoring and
qualification; the original Rust oracle is only a test reference. The packages
include source, build recipes, complete original results and bounded native-case
archives. Oracle binaries and Cargo caches are regenerated.

## Regular-map JSON and declaration admission

[The admission component](admission/README.md) parses raw UTF-8 JSON in HIA,
including recognized duplicate fields, nullable declarations, Unicode escapes,
ignored extension values, ignore-list precedence and embedded UTF-16 metrics.
The native corpus covers actual 8 MiB and one-million-line boundaries, 16,384
source/name declarations and their refusals. All 149 JSON refusal cases match
the original diagnostic family and source position; the seven declaration
error classes are also checked. Six qualification maps feed actual native
admission bytes into the original native mappings/content/query components.

This is the regular-map component. A non-null sections array explicitly returns
an indexed handoff before validating that array or later fields. Complete serde
error prose remains separate work. Complete indexed admission is implemented by
the distinct indexed component below. No public tool route
uses this private component ABI yet. Revision v4 corrects only two parser
functions and reruns the complete original corpus plus seven new cases; the
previous v3 source and evidence remain in Git history with their original scope.

## Indexed-map JSON and flattened mappings

[The indexed decoder](indexed/README.md) parses the complete raw JSON before
source-map domain validation, traverses embedded sections in HIA, preserves
original aggregate limits and error order, and emits declarations plus stable
sorted mappings with their section paths. Its gate contains 460 native calls,
398 complete Core VM comparisons and 439 actual original Rust requests. The
retained results compare 136 accepted maps, 221 JSON diagnostic families and
positions, and 81 domain refusals covering all 34 semantic error codes.

All 32,920 source rows, 32,897 name rows and 200,626 mapping rows are compared.
The v2 image also corrects typed-array and short-struct-sequence trailing-comma
classification. The separately published regular admission v4 now incorporates
the same correction, retaining all 269 previous fixtures and adding seven Rust
counterexample/control cases. Its full new gate replaces the earlier regular v3
gate in the current totals; historical v3 receipts remain at commit 45df9cc.
The new HIA orchestration uses the separately qualified v4 source. Content digests in this indexed gate are calculated
by the Python observer over actual native-decoded bytes; pipeline SHA-256
belongs to the separate HIA identity component.

The indexed image implements parsing, DFS, VLQ decoding and stable sorting.
The separately qualified indexed-report component below emits JSON using actual
native SMIX, query, content and identity outputs. Owned two-image and raw-request compositions are qualified below;
public runtime routing remains separate integration work. No source URL or source program is executed.

## Request admission and analysis identity

[The request component](request/README.md) preserves the original typed request
validation order and seven error classes, then computes the map SHA-256 and the
profile-bound analysis identity before JSON parsing. Its gate includes 273 actual
original Rust requests, 310 guarded native calls, 306 complete official-VM buffer
comparisons and the exact 8 MiB hashing boundary. The checked SHA implementation
comes from the fixed Hepta owner; an independent source review reverses the small
buffer-view adaptation and checks the original algorithm AST. All original
source-map tests and locked dependencies are preserved in the oracle recipe.

## Raw WorkerRequest JSON framing

[The raw JSON component](worker-json/README.md) emits HSRQ0001 in HIA using
31 functions, 641 blocks and 2,825 operations. The gate adds **395 native calls,
389 complete original-limit VM comparisons with ledgers, and 323 actual Rust
requests**. It covers object/sequence forms, duplicate/unknown fields, nested
positions, integer boundaries, UTF-8, escapes and private buffer capacities.
Six large cases, including exact 64 MiB raw input, are native-only.

The public recipe was executed from fresh source and oracle builds, reproducing
identical HIA and image bytes and the same corpus. Replay is counted separately.
The original Rust type supplies normalized reference values; the observer
mechanically frames HSRQ rather than claiming Rust produces that private ABI.
All native buffers, raw oracle streams and VM ledgers are retained.

Semantic checks remain in the request component. Full serde error prose and
positions, installed worker routing, and compatibility across composed-stage
input limits remain open. In particular, the 64 MiB raw JSON profile alone
does not qualify the later stage's narrower private input envelope.

## Complete large-result materialization

[The full-row supplement](large-materialization/README.md) adds six guarded native
calls using the unchanged mappings image. It materializes all 199,999 and 200,000
rows in both declaration and stable-sorted order, plus the 4,096-row descending
fixture. Every output byte matches the complete original Rust trace already
retained by the mappings package. This supplement replays those recorded Rust
results and makes zero new Rust calls. The six calls materialize 808,190 rows in
aggregate; the largest result is 9,600,032 bytes before an optional untouched tail.

Including this supplement, there are 3,423 native calls and 2,997 complete
native/VM buffer comparisons. A separate component observer permits the larger
result buffers while retaining the 10-second CPU limit, 256 MiB address limit,
read-only input, sealed executable image and guard pages. Compiler guards and
production qualification are unchanged.

## Complete one-million-line content materialization

[The million-line supplement](million-line-materialization/README.md) adds one
guarded call of the unchanged content image. It materializes all 1,000,000
UTF-16 line-index rows and compares every row with two offsets per line from
one actual source-rebuilt original Rust request: 2,000,000 offset queries in
total. The complete 16,000,064-byte result, untouched output tail, workspace,
native receipt and original request/response bytes are retained. The raw Rust
streams are losslessly compressed and verified before sealing.

This portable gate makes one new native call and one new Rust request, with
zero VM observations. Including both materialization supplements, the retained
authoritative gates total **3,424 native calls, 2,997 retained complete native/VM buffer
comparisons and 2,167 original Rust requests**. The initial fixed-oracle run
is retained as provenance in JOBS.json and is not counted again here. Original
compiler guards, the component CPU limit and the production boundary are
unchanged.

## Regular-map report JSON

[The report encoder](report/README.md) accepts actual native outputs from the
five upstream components and emits the original compact JSON bytes in HIA.
It owns pagination, query rendering, UTF-16 content-position checks, decimal
formatting, canonical string escaping and two-pass output measurement. Original
offset, query-coincidence and 1 MiB response refusals retain their order, and
all refusals preserve the caller's complete output.

The authoritative report gate contains 175 native calls, 169 complete VM
comparisons and 29 original Rust report/error references. Its fixture pipeline
adds 175 actual upstream native calls and one further Rust call to calibrate
the exact response quota. Actual JSON lengths 1,048,575/1,048,576/1,048,577 and
an exact 64 MiB packet are covered.

The public reproduction command was also run successfully from its sealed
package. It rebuilt the same source and image and made another 175 report
calls with 169 complete VM comparisons, reusing retained Rust and upstream
bytes. These reproduction calls are recorded separately and are not added to
the authoritative totals above; they make zero fresh Rust or upstream calls.

This is a regular-map component. Its private consistency checks do not
authenticate arbitrary caller-supplied frames, reject every payload overlap
or recompute the HSRO hashes. Provenance comes from the retained actual native
upstream calls. The fixture carrier is qualification code; complete HIA
orchestration and public runtime activation remain separate. Indexed reports
use the distinct kind-1 component below.

## Indexed and SMIX regular-map report JSON

[The indexed-report encoder](report_indexed/README.md) accepts kind-1 carriers
containing actual native SMIX, request, query and embedded-content outputs. It
emits the original compact JSON, preserves each record's source root, local
index and section pointer, and verifies that every copied mapping row equals
its native SMIX row. Regular roots decoded by SMIX retain `indexed:false`.
The existing kind-0 report component remains separate; this encoder rejects
kind 0, and it does not establish compatibility by relabeling old carriers.

Its authoritative gate adds 214 native report calls, 206 complete Core VM
comparisons, 40 actual original Rust report requests and one actual Rust quota
calibration. The fixture pipeline adds 109 native upstream calls. It covers
all four collections, nested sections, regular roots, UTF-16 content positions,
local/global indexes, 16,384 declarations, 200,000 rows, one million content
lines, depth eight, 256 sections, the 256/257-coincidence boundary, and exact
one-MiB-minus-one/equal/plus-one output sizes. The eight-MiB raw map is processed
by native producers and original Rust; only its decoded small report carrier
receives a VM comparison. No eight-MiB parser VM run is claimed.

The sealed portable recipe was independently rerun: it authors and builds the
same image, then executes 214 report cases and 206 complete VM comparisons using
retained producer and Rust bytes. Those replay counts remain separate from the
authoritative totals and make zero fresh Rust or upstream calls. The complete
920-file fixture archive and 1,285-file native-case archive are retained in
bounded, checksummed parts. The report remains a private component; producer
provenance and full resource ownership must be established by HIA composition.

## Reproducible dependencies

Use Hepta `09b54a915d22d268cb8912600b91783923da9c87` and the explicit 646,696-byte
development B3 compiler, SHA-256
`6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.

The original build observation contained an extra test-source inventory entry in
one helper contract. The four imported helpers and separately invoked native child
were subsequently taken from the exact Hepta commit and checked with a 49-file
fixed input set. All three components were rebuilt with the original guards and
budgets; every image is byte-identical to its qualified image. See
[the fixed-dependency build proof](fixed-dependency-rebuild/BUILD.json).
The authoritative job `1a27448b7d2-10ced-18895` succeeded with exit 0 and complete,
durable output. Original qualification reports are retained unchanged.

[The original oracle recipe](oracle/README.md) preserves 23 original source-map
tests and checks 110 locked dependencies against the original Runtime lockfile.
Four unrelated file tests are outside that test filter. A second build directory
was used for final comparisons. The query package carries its explicit original
query visibility adapter. Rebuilt debug ELF identities are validated through their
source, dependency, test and actual-binary manifests.

## Owned-buffer application observation

[The owned application observer](owned-application-observer/README.md) supports
the explicit development `selfhost_elf` profile used by HIA resource orchestration.
Its portable recipe was executed against three unchanged official owned-buffer
witnesses, with three complete original VM observations, three original native
child calls and three new observer calls. All return values and complete mutable
buffers agree; the original VM ledger report also runs unchanged.

The sealed package contains all 85 execution files and the exact byte identities
of the 56 original Hepta source inputs needed by this gate. It retains the closed `calloc`/`free`
libc boundary and separate application buffer limits. Compiler guards and
production/whole-runtime qualification remain unchanged. These allocator/ABI
controls are separate from the source-map algorithm counts above. Unknown prior
launches and incomplete attempts are preserved and contribute no passing counts.

## Regular source-map HIA orchestration

[The regular orchestration package](stage1/README.md) composes the preserved
request, admission v4, mappings, content and query functions into one owned HIA
application. HIA creates the component frames, manages temporary owners and
loans, computes content identities and emits the report carrier. Passing that
exact carrier to the regular HIA report image reproduces the retained original
JSON or report-refusal family.

The composed source has 108 functions, 1,414 blocks and 7,452 operations within
the unchanged compiler guards. All 82 imported component functions are checked
by a complete reverse-name transformation. The source, ELF object, linked image,
recipes and execution archives are retained in the package.

Its original gate contains **121 native calls, 83 complete native/VM buffer
comparisons and 21 additional complete resource VM cases**. The unchanged
official ledger validates 105 observations: 104 completed invocations and one
recorded stop at the original 10,000,000-step ceiling. The stop is not a completed
VM comparison or a successful cleanup observation. Eight large cases are
native-only. Twenty original-VM allocation-failure injections cover every
nonempty allocation in the query-and-content fixture; native allocator fault
injection was not performed.

These composed-pipeline counts are separate from the component totals. They
reuse 78 retained original Rust references and make zero fresh Rust or standalone
upstream calls. The sealed public recipe was also executed successfully with
byte-identical source, object and image, repeating the same 121/83/21
observations in a fresh directory. That reproduction is recorded separately,
not added to the original gate counts.

The regular orchestrator explicitly hands indexed inputs off. Its private
phase diagnostics preserve the original codes and byte offsets; public serde
error text and public runtime routing remain open. The separate WorkerRequest
JSON component implements typed framing.

## Indexed admission HIA orchestration

[The owned first stage](stage1_indexed/README.md) composes the unchanged request
and indexed decoder functions, owns their temporary buffers and emits complete
HSIX packets for the second stage. Regular and indexed roots use the same path.
All 94 imported functions survive complete reverse-name checks. The source has
106 functions, 1,345 blocks and 7,189 operations within the original guards.

Its original gate contains **604 native calls**: 534 first-stage calls and
70 second-stage calls. There are **451 complete paired VM comparisons**,
seven additional complete resource VM cases and **462 original ledgers**.
Four step-budget stops remain excluded from complete comparisons. Three indexed
stops retain their original ledgers; the regular stop also retains partial
buffers. Six VM allocation-failure cases preserve output and release all owners.

The public recipe was executed from fresh authoring and compilation, producing
identical source, object and image bytes. It repeated the complete gate using
retained Rust references and zero fresh Rust calls. Complete fresh buffers,
compiler buffers and archived observations were independently checked. The large
chain transports a 19,492,292-byte HSIX packet derived from 200,000 mappings and
6 MiB of embedded content. Historical extended-budget VM claims are not inherited.

The first stage's private input profile is 16 MiB. Its original 8 MiB map-text
semantic bound and error priorities remain unchanged. The raw-request chain
below records a real mismatch at this private frame boundary; this package does
not qualify all possible WorkerRequest inputs.

## Indexed report HIA orchestration

[The owned second stage](stage2_indexed/README.md) consumes an actual HSIX
packet and runs the complete query, embedded-content index, content identity
and indexed-report components in HIA. It preserves regular-root versus indexed
SMIX identity and emits the original compact JSON. The observer supplies
opaque buffers and executes the image.

The source contains 83 functions, 1,138 blocks and 7,009 operations under the
unchanged compiler guards. Reverse-name checks retain all 63 imported functions.
The owned ELF object imports only `calloc` and `free`.

Its active gate contains **150 native calls**, **141 complete native/VM
comparisons** and **142 original-ledger observations**. The `query-256` case
stops at the original 10,000,000-step ceiling and is excluded from completed
comparisons. Eight large cases are native-only. Two additional original-VM
baselines and **43 allocation-failure controls** verify balanced resource
release and unchanged output. Native allocator fault injection was not performed.

The sealed public recipe was executed with byte-identical fresh source,
object and image. It reuses 40 original Rust report references and makes no
fresh Rust calls. Original and fresh native input/output/workspace bytes match;
current receipts and strict ledgers remain separate from historical
extended-budget observations. These counts are separate from other component
and pipeline totals.

This gate starts from retained native HSRO/SMIX payloads. First-stage execution
and raw WorkerRequest admission have separate pipeline qualifications. The
observer admits input up to 64 MiB; HIA checks a narrower 32 MiB HSIX limit and
bounds its internal report packet at 64 MiB. Compiler and VM guards are unchanged.

## Raw JSON through all three native images

[The three-stage package](three_stage/README.md) feeds actual raw WorkerRequest
JSON to the HIA framer, passes its actual HSRQ bytes into the owned first stage,
and passes the resulting HSIX bytes into the owned report stage. The host copies
opaque emitted bytes; it does not generate mappings, identities, query results
or successful report JSON.

The original corpus contains **70 requests, 210 native calls and 70 fresh
original Rust calls**. All **59 successful reports match Rust byte for byte**;
11 refusals preserve the original report category and priority as structured
private errors. Complete original Rust diagnostic prose remains open.

The original gate records **162 complete native/VM comparisons out of
169 original-ledger observations**, with seven step-budget stops preserved.
All three VMs complete on 50 requests. Every request still runs all three native
images. The portable recipe independently repeated the same 210 calls, compared
all complete output/workspace buffers, and reproduced all 169 ledger files and
the seven budget partial buffers. It reused the 70 actual Rust responses and
made no new Rust calls. Reproduction is not counted as additional semantic cases.

A separate four-request audit demonstrates the entry-domain gap: HSRQ lengths
above 16 MiB can be refused by the observer or private first-stage extent guard
before the original invalid-identity, pagination or 8 MiB text refusal. That
audit adds eight actual native calls, four actual Rust calls and three observer
refusals before entry. Its status remains OBSERVED_COVERAGE_GAP. The original
images, failed boundaries and all successful corpus evidence are preserved.

These pipeline counts remain separate from the individual component totals.
The package pins all three source/image/observer identities and official Hepta
inputs. It does not register a public route or claim installed worker,
production, cancellation or whole-runtime replacement.

## Integration scope

Public routing for WorkerRequest JSON, full serde diagnostic text, complete entry-domain
compatibility, cancellation and MCP routing remain separate work. Owned indexed
orchestration and the fixed raw-request corpus are qualified above. These component gates bind the fixed Hepta dependency below; they do not
assert compatibility or qualification for a different current compiler.

This increment does not change public tool registration or the default runtime.
Public-route qualification, production activation, whole-runtime replacement and
old-stack removal remain false. Each component README documents its ABI, limits
and exact reproduction commands. Paths in historical receipts describe their
original runs; new runs use explicit fresh output directories.
