# Explicit HIA scalar leaf ABI/reuse delivery

The Runtime provider selects the HIA-owned v3 producer through the existing twelve HIA tools. Operator configuration owns the executable, manifest, source pins, delivery and execution selection. Agent requests cannot change these authorities.

| Operator selection | Behavior |
| --- | --- |
| `selfhost-scalar-leaf-reuse-v3` | Explicitly planned shared output and independent supplied-byte verification. |
| Matching `selfhost-scalar-leaf-reuse-execution-v3` | Bounded evaluation and adoption with fresh proof in each disposable child. |
| Previous v1/shared profiles | Their original producers, proofs and execution selection. |

## Install and discover

Use `config/hia-worker-selfhost-leaf-reuse.example.json` or `config/hia-worker-selfhost-leaf-reuse-execution.example.json`. Replace each placeholder with the actual installation identity. Build the producer with the matching Hepta source and current cold evidence through `tools/build_hia_scalar_leaf_reuse_native.py --compiler ... --cold-report ... --output ...`; pin its `producer-manifest.json` and complete SHA256. A predecessor cold report cannot qualify this producer.

The source pair is selected in `config/hia-source-pair.json`. The current catalog file SHA256 is `0a5897f6b31fed8cb45fba045573061c74b1da3bc63ec40ac9eb0c60f0bfdb56`. All twelve input schemas, tool names and descriptions remain unchanged. Four output schemas receive only the v3 delivery, execution and proof-method enum additions across eight explicit schema locations.

Agents discover the selected manifest, profiles and complete `plan_schema` from the actual Worker. Store the complete plan through `hia_artifact`, bind its Core digest, and select `output_kind: "shared"` and `codegen.kind: "explicit_scalar_leaf"` in `hia_emit`. References are complete objects issued by that installation. The matching Hepta document `docs/HIA_AGENT_SELFHOST_SCALAR_LEAF_REUSE_V3.md` specifies the plan format and admitted operations.

## Native domain and proof binding

The domain is one pure primitive-v8 u8 argument/result, one straight-line block and at most 64 supported operations. Every SSA register, constant encoding, operation form, operand reuse choice and SysV parameter/result register is explicit. The HIA producer validates the ABI and live-register conditions before emitting the actual ELF object. The host retains Core admission, representation serialization and custody. A separately identified linker creates the zero-import shared image.

The proof method is `independent_selfhost_scalar_leaf_reuse_validation`. It checks original objects and final bytes under the scalar leaf layout and `hia.safe-core.pure-u8-scalar-leaf.abi-reuse.v1` instruction policy. Runtime binds the method, `hia-selfhost`, explicit plan kind and delivery marker to the selected profile. Previous v1/shared proofs and execution markers cannot satisfy a v3 result binding.

Execution requires the separate operator selection. Each child proves its supplied bytes afresh and observes the complete executable mapping before and after calls. Baseline and candidate retain independent immutable subjects. Original resource limits, job identities, budget ownership, slot generations, leases and restart rules continue to apply.

## Historical observations and qualification

The prior catalog `6303e21c8af22e5bbb339754e396f5cde62f4c8fef719f56b5f7241e49038b41` is retained byte-for-byte for observing already owned jobs. Such observations cannot admit new jobs, acquire release leases or enable v3. Earlier retained families and the separate eleven-tool C703 build remain closed to v3 selections.

Offline schema/provider controls establish routing and contract behavior. A Runtime stdio MCP execution claim additionally requires the matching binary, actual tools/list, original objects, fresh proofs, live-byte observations and terminal process evidence. Predecessor evidence retains its original source identities. A smaller artifact alone establishes neither latency improvement nor positive net benefit. Whole-language soundness, a fully self-hosted Worker, other targets and full application support require their own implementation and qualification.

The additive `.github/workflows/hia-scalar-leaf-reuse-integration.yml` lane builds the exact Runtime event head and selects Hepta through the shared source-pair generator. The generator also checks both active native-driver catalog identities. The existing common, audited and explicit-product lanes remain required.

The new lane runs `tests/hia_native_leaf_reuse_mcp_integration.py` against actual Rust stdio and authorized SSH. It observes the baseline and candidate over all 256 inputs, holds a candidate lease across rollback, restarts the real stdio process, replays every original business request without a new Worker owner, and consumes the retained baseline with a new lease. Each of the five native child executions requires its own supplied-byte proof, complete live executable mapping and full RAX observations. Durable release must make the held lease unavailable.

CI keeps the original 60-minute lane and 180-second cold-build gate, 120-second contexts, 10-second native calls and selected resource bounds. Its final outcome requires all seven named stages, an original v3 `report.json`, unchanged complete source identities and the actual build's binary SHA256. Missing, failed, cancelled or skipped stages remain `HOLD`. The evidence artifact contains the exact output directory, cold output, original Worker owners, objects, final images, proof queries and child observations. SSH keys and private controller state stay in the separate sibling `.private` directory and are excluded from that artifact.
