# Controller lifecycle sequence repair

The original fit11 source-owned native trial at `517378e68e033c50aba80cedf44a2952d12c1e75` completed its native graph, one-coordinate Plan and mandatory byte inverse. Its overall qualification failed when the driver tried to start a second controller before closing the first controller that held the exclusive state lock. That original failure is preserved. No native planning is repeated by this repair.

`ControllerSequence` caches each actual shutdown receipt. The driver must close the first controller, observe exit0, process reap and joined error-free readers before starting another controller on that state. If cleanup is uncertain, no next owner starts. Final cleanup reuses the same receipt, instead of calling the original close API twice.

The new stdio controller is a **different owner**. It may test the expected foreign-owner rejection; it cannot impersonate or resume the original stdio owner. If a later check fails after the original owner closed, the driver can independently read and compare its already verified inverse bytes. It does not issue a new restore as the old owner.

## Executed public lifecycle control

The unchanged release ELF `0c2e0a4f43d76ae8c2e161c3d6dac9309ed30ef9b0a92be0f9a78100a3878378` (28,166,280 bytes, original source `314605d41c5191a51f0f0cec096c1b97fe308824`) and unchanged helper `7c7e504f2227846d6434ba1306454455aea1c3178799def379e5c37f1f54735d` were used locally with a new public empty state and all remote capabilities disabled.

Three real controller processes were observed: the first initialized; a concurrent second process failed at the state lock with exit1 and zero stdout; after the first exited0 and was reaped, a new controller successfully initialized on the same state and exited0. Six gates passed, including reuse of the actual first shutdown receipt and a separately manufactured close-error refusal. No original checkpoint, graph, head, planner, optimizer or parameter-edit operation ran. Raw requests, responses, stderr and result are retained under `evidence/`.

The actual complete child CPU was 0.015839 seconds. The driver process CPU through its result snapshot was 0.083917773 seconds (including imports); body wall was 0.08285120100481436 seconds. Extracting and re-verifying the existing ELF cost a separate 0.37201229599999996 CPU seconds and 0.38983617500343826 wall seconds. Result serialization after the recorded snapshot is not silently claimed included. There was no build or artifact download for these controls.

Reproduce with the existing qualified executable and original helper:

```sh
python3 -B qualify_sequence.py /path/to/qualified/hepta-runtime /path/to/tests/rea_javascript_cancellation_external.py /new/public-control-output
```

The helper is already present in the parent Runtime source and is supplied explicitly; it is not regenerated. The protocol labels its exact bytes `original_mcp_helper.py` for the local executed copy.

## Current scope

Both the Q147 byte-trial driver and the source-owned single-bias driver had this sequencing error. Their revised source remains DRAFT until reviewed and sealed for its permitted use. The original native scientific attempt is not eligible for replay. A continuation on its saved state may audit immutable recovery/inverse bytes and exercise a **new foreign owner**, while preserving the original FAIL.

The existing verified HTTP credential scope provides a separate possible durable identity: `src/mcp/runtime/caller_scope.rs` hashes an already verified token and fixes it in `SessionOwnerBinding`. The Renewal Authority also requires identical current policy, state and roots. No credential is accepted as a request-supplied owner string, and an old stdio claim cannot be migrated into this scope. Actual HTTP restart-and-recover qualification remains a separate unexecuted gate.
