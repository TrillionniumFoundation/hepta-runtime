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

## Verification retained with this revision

The 12 pure-model controls exercise all three original consumer formats, exact physical membership and selectors, source identities, collection products, retained authority, and invalid inputs. The original eight I/O controls check job/report binding, complete stream retention, prior-author lineage, no-follow single-link reads, file modes, post-capture changes, and finalization after an earlier failure. They ran on the configured `ai395` host under the original 20-second owners with three-second cleanup and observed ECHILD, with zero skips. Their complete reports and byte pins are in `verification/`.

These source controls qualify the input-author implementation. Each actual component, installed set, capsule, and final Worker still requires its own execution evidence. The original Core and Runtime consumer programs and their original 150-second native owners remain unchanged by this package. The author keeps native, live, and whole-Worker qualification fields false.

## Original uninstalled cost output and actual inventory

The actual store producer writes its uninstalled cost flat file with mode `0600`. The data author explicitly accepts `0600` and `0644` for that one read-only input, binds the observed mode in its report, and rechecks the same physical file before completion. Installed `physical_files` retain their exact modes. No producer file is chmodded or executed by this author. The ten current I/O controls include the private-output case, rejection of writable or executable alternatives, and rejection of a later mode change; they passed on `desktop` under the original 20-second process owner with three-second cleanup, ECHILD, and zero skips. The independent static review also confirms that the original eight control methods and installed-mode checks are unchanged.

The first actual inventory input is retained under `verification/actual-inventory-r1/`. It binds Core `b0a7ad3ff2c01f1f68e4b03461c470bca355343b` and Runtime `7e6e30cd30f3b4b83286835e0a72ccb79e262d53`, the full 4,765-file and 11,652-file source inventories, and the original request, business, store, artifact, and carrier executions. Those five producers completed 18, 15, 49, 4, and 14 native compile or pack calls respectively. The data author checked their original commands, BUILD files, H terminals and complete output captures, then completed with both source trees and all inputs unchanged. Its own native and project-producer execution counts remain zero. The read-set, capsule, installed Worker and live qualification remain separate downstream work.
