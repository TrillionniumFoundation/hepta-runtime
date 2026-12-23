# Core826 Native Read live qualification

This experiment prepares and verifies the ordinary Native Read lifecycle for
Runtime `221e798a940bb25384654550fb5c9f6f4efdfca9` and the explicit source
domains below. Source-data controls and real runtime qualification are separate
operations.

| Domain | Commit | Tree |
| --- | --- | --- |
| Business Core | `82624c4070a947982595e49b49d1a428675f6dd0` | `d1ad8a28295df6368492e01a6e08bb251c6fe998` |
| Captured journal/subject helper | `866105d23c472ea8ccff269909c90f1351b736a7` | `b97dbfbfb01586f4f04a688e28ddddf1a63dc7c5` |
| Original native seed implementation | `83be1421d785133cec77363e9b17ff48ec29488f` | `71058ec3f571a68ce4c40d4da1be3f62a6fb05d6` |

## Source controls

Run these commands on the configured developer host, with a fresh private
`TMPDIR` and a separate output directory. Fixtures include original source
metadata and explicitly synthetic process, Actions, and ELF-shaped buffers.
These buffers are read as data and cannot authorize runtime execution.

```sh
python3 -I -B source_controls.py --fixtures fixtures --output /private/output/source.json
python3 -I -B release_source_controls.py --fixtures release-fixtures --output /private/output/release.json
python3 -I -B prepare_source_controls.py --driver-root /absolute/experiment --fixtures fixtures --release-fixtures release-fixtures --output /private/output/prepare.json
```

The original developer-host execution completed 36 protocol/capture controls,
11 release-artifact controls, and 9 complete-plan controls: 56 passed, zero
skipped. It used the retained 60-second source owner and 3-second cleanup;
ECHILD was observed and every frozen input was unchanged. The original
source report and owner receipt are under `source-validation/`.

## Reviewed release source adapters

The original release reader admitted two complete, separately reviewed six-source sets.
The original set and its fixtures remain unchanged. The operator-package set
uses the exact builder and release workflow introduced by Runtime
`3e440f07adc5e478f34724e388ff97f520409c14`, together with the unchanged original
CI workflow and Native Read source controls. Builder and workflow identities
must belong to the same reviewed set; individually known files cannot be mixed.

The operator-package change adds the selected installer import closure and an
extracted-package client check. It preserves the original four-member build
artifact, build record, Rust commands and deadlines. Admission still requires
actual same-head, same-attempt workflow results, both unfiltered feature runs,
complete PASS inventories, and both original binary identities. It does not
execute an installer or establish package, service or Native Read qualification.

`release-operator-fixtures/` retains the two reviewed source files as inert
text. Two additional data controls accept their complete pair and refuse
mixed or modified pairs even after the synthetic source tree, build record and
archive have all been rebound. These synthetic records never authorize a live
call. The original 56-control execution above remains historical; successor
controls and actual release execution have their own retained results.

## Actual live admission

`prepare_live_plan.py` requires the actual Runtime executable, its complete
source inventory, an explicit external collection locator, the new Core826
subject/profile/ledger/entry/staging, and complete original build/test evidence.
The developer route binds both unfiltered nextest commands, complete summaries
and PASS inventories, both original START digest goldens, and the immutable
development binary. The release route binds the original same-head
workflow/run/attempt, complete private artifact and both binaries.
Both routes check the captured Runtime source's release-pair contract against
the business Core.

The three source domains are checked independently. A helper tree cannot be
relabelled as business code or as the native seed implementation. Installation,
capsule and ordinary-Read producer identities remain explicit. Source-only
staging cannot claim manager authority, a lease, or a live result.

`run_owned_live_read.py` admits the fixed plan under the original 150-second
outer owner and 3-second cleanup. Individual requests retain 20 seconds and
3 seconds cleanup; native execution retains the original 3-second
fork/reap/EOF boundary. The qualifier checks original manager custody, held
cgroup descriptors, same-owner observations, journal release, complete
payloads, source and installed bytes, and normal controller restart.

The checked-in configuration is an original data fixture for one explicit
developer-host installation. Actual files, host authority and the selected
binary must be captured again before use. The driver never installs or
extends sudo authority and never retries a business operation automatically.

## Current evidence boundary

The separate Core826 input author, seven actual native seed operations and
journal initialization passed on their original source domains. This commit
records the tested live qualifier and its source controls. It does not claim
that Runtime221e completed its full Cargo/release matrix or that the live
manager/lease workflow executed. Cross-boot recovery, keeper restart,
deployment and whole-Worker qualification remain separately required.

## Selected Runtime release sources

A third complete six-source set records the reviewed release builder, exact-head
CI workflow, release workflow, and three Native Read Rust contract files for
the selected Core b0a7 Runtime successor. Its release source gate includes the
43 explicit-product source controls, and the original Rust wrapper checks the
actual 31, 45, and 67 Python control inventories with its original deadlines.

`release-selected-fixtures/` holds the six exact source files as inert data.
Four additional source controls accept the complete set, enumerate all 24
combinations of individually known sources (three complete sets are accepted,
21 mixtures are refused), reject all six independently changed sources after
complete synthetic rebinding, and retain the original CI success and feature
requirements. The original two source sets and 13 release tests are retained.

This update changes release-source admission. The explicit business, helper,
and native-seed domains above keep their original identities. Current-pair
business staging requires its own input author and actual native qualification;
release-source fixture controls supply no runtime or lease authority.
