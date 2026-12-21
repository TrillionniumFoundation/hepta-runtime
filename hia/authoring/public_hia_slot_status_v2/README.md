# Current-source slot protocol v2

This explicit qualification entry runs the retained slot protocol on the complete
current business sources selected by the caller. It preserves the original
18-case, 415-call transaction domain and its full response-byte oracle.

The v1 composition uses an older catalog in two active places: the input-schema
workspace and the default argument of the output-schema Runner. The v2 binding
makes both selections explicit, checks the service catalog before dispatch, and
refuses an incompatible output catalog before calling the original Runner.
The retained support sources and their legacy catalog constants remain unchanged.

The current service also separates the slot-result reference method from its
optional installed native result owner. The old result oracle's three-field
SimpleNamespace cannot bind those current methods. The v2 oracle keeps the
original foreign_oracle code object, payload copying and error conversion. Its
private constructor creates an uninitialized current HIAAgentService object with
the exact original three fields and _slot_result=None. That object supplies the
reference comparison only. Actual transaction results still execute the admitted
HIA ResultCaller, with the original full result comparison.

## Reviewed source domain

The reviewed business profile is **current-core-twelve-tool-v1**, including catalog
SHA-256 **6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18**.
All eight complete selected HIA sources have explicit byte sizes and hashes in
current_protocol_executor.py. Their origins must come from a v2 source selection
and a v2 component summary for the exact declared compiler and runtime revisions.

The entry requires these independently retained inputs:

- An unchanged compiler Git worktree and index at the full declared commit.
- Complete modular baseline and recursive/bool G0-G3 generation reports.
- The original four current-consumer drivers at their reviewed source hashes.
- Eight complete consumer reports and eight HIA source-packer bridge reports,
  totaling 80 compilation calls and 200 bridge calls.
- The separately source-compiled HIA ABI packer and all original producer files,
  owners, requests, mutable outputs and observations.
- A complete current 221-member author preparation, original 64-role replay,
  and complete journal, ledger and slot-result author records.
- The original transaction fixture from Hepta commit
  **05d830f89dc4b1622b33e8840a2e4fa394460391**, path
  **tests/test_hia_agent_slot_status.py**: 32430 bytes, SHA-256
  **81675396bd5b1ebfbec43db7b909fac9baddbcb4aec2d1b2627e9229e80ae7a8**.
  This file is captured for comparison and is never imported or executed.
  Obtain it from the fixed Git object; it is not copied into this source directory.

The current fixture is fixed at 38040 bytes, SHA-256
**b04cfa096342b5f8ce69dc0b4b897e0b85118e914e27c9181a2201138ff0ac51**.
The complete SlotStatusCases class, including its helpers and 17 original test
methods, must have the same AST as the fixed original. The composition selects
the original 16 transaction bodies and adds its unchanged two protocol cases.
The remaining direct API case is replaced by the original ten protocol refusal
assertions, including unchanged SQL and zero journal dispatch.

The current reference service file is fixed at 235600 bytes, SHA-256
**8d2b1e6b01a15e9ed18656969ba1076853e6310e6cc6392d8cdc21490e43877d**.
The oracle refuses a different service source, reference-method identity,
original oracle binding or constructor field set.

## Qualification steps

Before any business target runs, the entry:

1. Checks the full selected Git commit, tracked worktree and index.
2. Admits the actual complete 160-stage G0-G3 lineage using unchanged CurrentG3.
3. Captures all 221 prepared source members and declared POSIX modes, retained
   runtime adapter files, and originally absent author inputs.
4. Replays all 64 canonical current author roles, all 62 unique complete sources,
   and the supplemental complete HTTP source. It separately regenerates the
   complete journal, ledger and slot-result sources.
5. Repeats all three whole-source word64 projections and exact inverses.
6. Admits every consumer and bridge using original admit_bridge, including all
   25 bridge outcomes and original owner custody.
7. Maps only complete admitted classic images with the original sealed,
   read-and-execute mapping.
8. Executes the original protocol suites, captures the actual unittest result,
   and requires exact native counts and 25 current reference comparisons.
9. Rechecks source captures, producer custody, the complete source inventory
   and both Git identities before publishing success.

| Component | Original calls |
| --- | ---: |
| SDK | 46 |
| HTTP session | 46 |
| Input schema | 42 |
| Agent journal | 159 |
| Slot ledger | 21 |
| Slot result | 25 |
| Output schema | 34 |
| MCP reply | 42 |
| Total | 415 |

Every output-schema call explicitly passes the current catalog to the original
Runner. Every protocol invocation checks the selected service catalog and puts
the same current catalog into the input workspace. Request arguments retain
their original semantics, including changed catalog under the same request key.

The complete original native Runners, memory guards, time and CPU limits,
cleanup, SQLite transactions, refusal assertions and full MCP byte comparisons
remain in force. A successful summary cannot replace the actual owner receipt
or unittest result.

## Invocation

Use the interpreter and native prerequisites required by the selected compiler's
original workflow. The recorded current source chain used Python 3.14.10 and
Clang 20, preserving original per-owned-process budgets. The entry requires
isolated, nonoptimized execution without bytecode writes.

All input paths below must exist; the output directory must be new. The directory
containing this v2 entry can be separate from the unchanged runtime source tree
that authored the selected producer records.

~~~sh
python3.14 -I -B hia/authoring/public_hia_slot_status_v2/qualify_current_protocol.py \
  --compiler-root /absolute/compiler-source \
  --compiler-commit FULL_40_CHARACTER_COMPILER_COMMIT \
  --baseline /absolute/complete-modular-chain \
  --baseline-report-sha256 REVIEWED_BASELINE_REPORT_SHA256 \
  --generations /absolute/recursive-bool-generations \
  --generations-report-sha256 REVIEWED_GENERATIONS_REPORT_SHA256 \
  --drivers /absolute/runtime-source/hia/scripts/service_current_g3 \
  --runtime /absolute/runtime-source/hia \
  --source-selection /absolute/current-producer/SOURCE_SELECTION_CURRENT.json \
  --source-selection-sha256 REVIEWED_SOURCE_SELECTION_SHA256 \
  --components /absolute/current-producer/components \
  --components-sha256 REVIEWED_SUMMARY_CURRENT_SHA256 \
  --packer /absolute/current-source-compiled-slot-packer \
  --packer-report-sha256 REVIEWED_PACKER_REPORT_SHA256 \
  --original-fixture /absolute/original_05d830f8_slot_fixture.py \
  --output /absolute/fresh-current-protocol-output
~~~

The digests identify previously reviewed complete producer reports. The gate
also checks actual contents, source identities, owner receipts and retained
bytes. A digest alone is not successful qualification.

## Controls

The command below runs 14 catalog/source controls, nine current reference-oracle
controls, and five unchanged v1 custody test bodies with their subjects bound
explicitly to the v2 executor and qualifier. The v1 test file stays in its
original directory; no duplicate test file is required here.

~~~sh
python3.14 -I -B hia/authoring/public_hia_slot_status_v2/test_current_catalog_binding.py \
  --runtime /absolute/runtime-source/hia \
  --hepta /absolute/compiler-source \
  --original-fixture /absolute/original_05d830f8_slot_fixture.py \
  --output /absolute/fresh-binding-control-output
~~~

These 28 controls exercise catalog forwarding and refusal, service/input
consistency, changed-request-catalog behavior, full fixture identity, the
unchanged sealed mapping and call counts, current reference positive and
negative results, unchanged payloads and original module bindings. They load
no native target entry and are reported separately from native protocol calls.

## Separate current output-schema gate

The ordinary response owner deliberately refuses role 7. Full verify responses
use the separately generated verify profile, compiled and bridged as a ninth
component outside the eight protocol totals.

The current complete-pipeline, Core-equivalence and scalar-call output branches
require separate response/verify qualification. The selected current run has a
separate 58-call gate: 54 complete valid/invalid examples, two role-isolation
controls and two wrong-catalog controls. Those calls are separate from the
415-call protocol and must retain their own actual reports and owners.

## Remaining product boundaries

This gate proves the explicitly selected current source composition and original
slot transaction domain. Ordinary dispatch, audit, admission, durable public
service/worker execution, matching installed-worker custody and default/public
route selection remain separate gates.

SQLite, object transport and the inner business envelope remain hosted. A passing
report keeps ordinary service, full service, default route and old-stack removal
false. The compiler cold chain is a separate prerequisite; it does not establish
full public-service cold qualification.

Keep original producer directories and immutable reports available for later
re-admission. Historical failures, partial runs and cancelled owners retain
their original statuses. The initial v2 attempt reached 208 native calls and
failed on the obsolete oracle proxy before any slot-result call; its sources and
reports remain retained separately from the corrected full attempt.
