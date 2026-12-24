# Native control source inputs

This directory supplies the exact HIA assembly, input Core, and fixed workloads for the paged F32 owner's two native control functions. It contains no native executable, installed configuration, model data, or execution receipt. Keep these six files byte-for-byte intact when checking the recorded source identities.

## Files and interfaces

| Files | Function | Fixed cases |
| --- | --- | ---: |
| transition.hepta, transition.core.json, transition.workload.json | wsp_transition | 46 |
| acceptance.hepta, acceptance.core.json, acceptance.workload.json | wsp_acceptance | 20 |

Both assembly files use hia-asm.v1 with hepta.hia.program.v8. Each function accepts six exact u64 words and returns one u64:

- wsp_transition(phase, event, expected_epoch, observed_epoch, evidence_kind, outcome) returns a phase in 0..7. It checks bounded control codes, matching epochs, and a known outcome before allowing ordered transitions. Unknown state remains phase 7 unless the specified recovery event and evidence permit parent restoration (6) or rollback pending (5). A retained phase 6 still requires valid admission.
- wsp_acceptance(q_new_code, b_new_raw, q_old_code, b_old_raw, margin_raw, evidence_mask) returns 0 or 1. Acceptance requires mask 31, a positive margin, and, in mathematical integers, q_new_code - q_old_code >= b_new_raw + b_old_raw + margin_raw. Ordered guards precede every checked subtraction. The function does not authenticate the evidence mask or establish the underlying metric's meaning.

The existing owner validates typed evidence and constructs the acceptance mask after verifying the required artifact roles. Native control does not replace that issuer, the original SQLite publication transaction, complete parent restoration, or original execution-scope observation. See [the owner integration](../NATIVE_OWNER_INTEGRATION.md).

Both workloads use schema hepta.hia.agent.workload.v1, warmup_iterations=0, and repetitions=1. They cover selected valid, rejected, unknown, recovery, and unsigned-boundary inputs. The 46/20 cases are finite regression inputs; their presence is not an execution result or an all-input proof.

## Source identities

Hashes cover complete UTF-8 file bytes, including whitespace and final newlines. Reserializing a Core or workload JSON changes its byte identity.

| File | Bytes | SHA256 |
| --- | ---: | --- |
| transition.hepta | 3230 | a65cd780a52246a683323fa1a00dfdf357c760c85e107ae220c19cf21efe9a1e |
| acceptance.hepta | 1704 | c5b5f1d85661bfd3d2cea8c59db3a280127286fa6323fdc7dc2415baac5da5d8 |
| transition.core.json | 6455 | 920814750868a3e9d5b05b506f72f0504febe9b82ca8f9be556b2ee662e97b0a |
| acceptance.core.json | 3594 | ec217a6ff2856819d8403c66cba03d1d4dee6e2fc69120a108dc914c605ac2e6 |
| transition.workload.json | 11503 | 602c2afdc00eeeea4b7f433304afc68d902d1a21a309db3d1d1539bcb2cadcee |
| acceptance.workload.json | 5440 | 0ed49d26a2086e57fe64ef0463f1625a0dd1b0895d92beefb71c1d45277959e5 |

The assembly hashes match CONTROL_SOURCES in ../native_owner_integration.py. The Core hashes match ROOT_OBSERVED in ../root_qualify.py. These files supplement the existing eight Python source files; they do not change that qualifier's FILES inventory or silently update its runtime epoch.

## Rebuild and qualification entry

Use the original admitted Runtime owner and its existing source, profile, context, and resource controls. The public entry is described in [HIA Agent-native tools](../../../../docs/HIA_AGENT_NATIVE_MCP.md): obtain the actual manifest with hia_describe, read complete issued artifacts with hia_read, and use the returned catalog's exact hia_artifact, hia_context, hia_candidate, hia_verify, hia_emit, and hia_evaluate contracts. A different or unavailable installed epoch remains a refusal; these files do not authorize changing service configuration or substituting an installation.

For each function, retain the exact assembly and input Core, verify their identities, and bind any import/canonicalization result to that same subject. Require the selected native target's real Core admission, build and applicable proof receipts before evaluation. Run only the corresponding unchanged workload under the original bounded context and retain its complete returned results. Source bytes, emitted bytes, finite workload results, and independently checked all-input claims have different scopes; any proof applies only to its recorded subject, claim, and admitted semantics.

After actual native qualification, the existing owner can supply the two admitted retained leases and qualification artifacts to LeasedNativeControl. The separate owner-level entry is root_qualify.qualify(plan_path, plan_sha256, environment), with the original frozen plan, exact eight loaded sources, and already admitted OfflineNativeEnvironment. The source/runtime pins in ROOT_OBSERVED remain fixed. There is no standalone environment factory in this directory and no automatic retry or adoption.

Raw plans, host/interpreter paths, admission and build evidence, invocation records, process-scope observations, and lease-release receipts remain with the original authorized owner. This public directory provides reconstructible source inputs and their limited contract; it does not publish those owner records or certify a new run, installation, model-quality result, or physical-crash recovery.
