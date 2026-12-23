# NativeRead component input authors

This package deterministically derives the original inventory, read-set, and capsule input documents from completed, independently retained component executions. It preserves the original consumer formats, explicit source identities, native budgets, and authority boundaries.

The implementation separates the pure data model in `source/component_slot_model.py` from admission and physical-file checks in `source/author_component_slots.py`. The files under `reference/` retain the exact consumer functions, input templates, and fixed observers used to check those relationships. They are independent review inputs and are never substituted for the selected Core or Runtime source tree.

## Required execution order

| Input document | Required completed producers | Required previous authored inputs |
| --- | --- | --- |
| `CURRENT_INVENTORY_INPUTS.json` | request, business, store, artifact, carrier | none |
| `READ_SET_INPUTS.json` | inventory, launcher, collection | inventory input |
| `CAPSULE_SOURCE_PINS.json` | install | inventory and read-set inputs |

Each predecessor supplies the original report, authoritative H process terminal, and complete H stdout/stderr capture as separately pinned files. The completion message must bind the same job, phase, report path, byte extent, and hash. A successful unrelated process cannot satisfy a predecessor. Prior authored inputs must retain the same author bytes, source pair, complete source inventory, and after-read checks.

The selected plan has schema `hepta.audit.native-read-three-slot-plan.v1` and the closed keys `schema`, `kind`, `inputs`, `generated`, `predecessors`, `slots`, and `output`. External inputs use explicit `path`, `bytes`, and `sha256` fields. The original source observer admits the complete Core and Runtime source rows, generated program document, package mapping, and phase inputs. The author recaptures every actual product, validates the original command and process-owner records, and checks both full source trees and all captured input files again before publishing its report.

Run the author with explicit `--source-observer`, `--native-observer`, `--late-observer`, `--plan`, `--plan-bytes`, `--plan-sha256`, `--runtime-commit`, and `--runtime-tree` arguments. The three observer files supplied through these arguments must match the fixed byte pins declared in the author. Outputs use new private directories and create-only writes. The author executes no project producer or native image.

## Current reader binding and actual controls

The current author fixes the three final observers by complete byte pins: source `7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360`, native `54926e62b95eac986dcbb1e1a89f687c38e5d3dfb200ae1ca59211d95438d203`, and inventory/install `7dd0f755b87d055a281aef37fae368f54a145f7f43c68bfd36ae0881cb7dc90d`. Both downstream observers bind the same source helper. The source helper expects all 18 current inventory controls. The native observer reads the exact collection report envelope, and the late observer admits the original private cost output while preserving installed file modes.

Actual executions on `ai395` loaded all three pinned observer modules, then ran the unchanged 10 I/O and 12 model controls with the original 20-second qualification and 3-second cleanup budgets. Both completed with zero skips, ECHILD, and unchanged captured source identities. The complete reports, process-owner requests and receipts, source snapshots, test streams, authoritative H terminals, and full H completion streams are retained in `verification/final-readers-r3/`. The separate `FINAL_READERS_ACTUAL_CONTROLS_REVIEW_R1.json` binds these originals. The earlier static binding report remains unchanged and therefore still says that no execution had happened at its own observation point.

Only the three observer pins and the downstream-control comment changed in the author; every author function and class has the same AST as the previous revision. The model and both test sources retain their exact bytes. The current `reference/current_inventory.py` is the formal source successor that accepts mode `0600` or `0644` for the uninstalled read-only cost flat. Installed `physical_files` still require their exact modes, and observed source identities are checked again before publication.

## Historical originals and fresh producer requirements

`verification/actual-inventory-r1/` retains the inventory authored from the five completed producers on Core `b0a7ad3ff2c01f1f68e4b03461c470bca355343b` and Runtime `7e6e30cd30f3b4b83286835e0a72ccb79e262d53`. Its original author pin and source pair remain visible. It does not qualify the current author or a successor Runtime tree. The earlier control reports also remain historical records of their original source bytes.

The current author has completed zero new native inventory, read-set, or capsule slots. A changed Runtime source requires fresh producer reports and original terminal captures before any of those slots can be authored. Installed Worker and live qualification require their own completed downstream executions. Source controls and deterministic input creation do not set native, live, or whole-Worker qualification fields.
