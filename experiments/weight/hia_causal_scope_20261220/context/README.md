# Typed behavior-context adapter for HIA scope8

This research-only adapter joins a readback-verified weight owner, an actual model-loader context, and a separately qualified HIA dependency kernel. It computes necessary edit scope and cache recomputation. It never establishes better model quality or production eligibility.

## Contracts

- `graph_u64_decimal` is a canonical decimal **string**. The real Laya graph is 36028797287412742, above 2^53. A JSON number is rejected; converting it through JavaScript Number can change the graph.
- Graph byte i lists dependents of prerequisite i. The low 8 return bits include changed nodes and their transitive dependents; bits 8..15 list unreachable claims. The HIA kernel itself is supplied and SHA-pinned, not reimplemented here.
- A binding contains at most 8 explicit semantic nodes, exact tensor names, exact cache names, and exact claim names. Unknown tensors/claims are rejected. A larger graph is not silently compressed.
- The supported model-family registry is Laya, Fit53, and HCSNQ001. Equal-looking weights or outputs do not permit mixing these families.
- Complete checkpoint identity is either one file, or a canonical map of all loader components. Composite identity requires an explicit edited component. Source-to-target validation permits only that component to change, keeping the base model fixed.
- Canonical identity JSON uses sorted keys, compact separators, ASCII escaping and **no trailing newline**. Composite SHA hashes the components map, not the containing identity object.
- Context identity covers loader code, tensor map, representation, Reset law, observation law, action map, objective/units, numeric profile, data manifest, and the dependency binding. These SHA fields describe the declared code/configuration contract; editable parameter values are bound by checkpoint identity. An unexpected identity mismatch is rejected before calling HIA.
- Existing owner commitments must match this context. All edited tensors must come from the verified owner manifest. The adapter does not infer the edit set from an Agent's quality claim.
- Cache readback records bind payload SHA, producer checkpoint and semantic context. Affected source caches, unrelated checkpoints or changed context force recomputation. A head-only edit can preserve conditional law while changing policy and closed-loop state occupancy.
- Native closure is a necessary influence test. Admission returns `scope_is_necessary_only=true`, `model_quality_proven=false` and `production_eligible=false`.

## Files and tests

`behavior_context.py` supplies the typed parser, immutable identities, dependency binding, cache plan and SHA-pinned ctypes bridge. The two JSON schemas document wire formats; cross-field and exact SHA rules are enforced by the Python adapter.

`test_behavior_context.py` uses explicitly synthetic checkpoint/context identities. Its Laya graph and six tensor names are the separately reviewed real binding. Its small Fit53 graph is an adapter fixture, not a new source audit of a full loaded Fit53 model. The same tests run with an independent host breadth-first oracle and with the actual HIA kernel.

Example:

```sh
python3 test_behavior_context.py --native-library /path/to/wsp_scope8.so --native-sha256 EXACT_SHA --result RESULT_NATIVE.json
```

All test receipts retain source hashes, backend identity, calls, timing and full test logs. No model, training, Q147 solver, Actor or NDU call is made by this suite.

## Integration boundary

The real Laya package currently has a **partial** behavior context. Missing data, full numerical, representation, Reset and observation-law identities are not filled with test hashes. A source graph can be valid while that real evaluation remains inadmissible.

The existing Rust owner must provide its verified EvaluationSubject plus complete manifest members. The registered loader must produce the actual loaded BehaviorContext. This prototype does not claim that such a loader adapter is already wired into the running MCP service. Patch/restore remains owned by the existing HeptaRuntime transaction path; this module does not mutate checkpoints or choose a production incumbent.

The qualified numerical kernel and adapter prevent incorrect scope declarations; end-to-end quality still requires the original held-out and NDU/utility gates for the exact model and target.

## Native bridge publication precondition

The public ctypes bridge validates each Python argument with exact `type(value) is int` and uint64 bounds before conversion. It rejects bool, negative, oversized, floating and text values without wraparound. Zero/high domain mask bits are deliberately passed to the qualified HIA ABI, which returns its INVALID flag.

Library SHA checking assumes the shared object is in an already verified private immutable publication location. This Python bridge is not a new immutable native-artifact owner. Constructing an OwnerArtifact is likewise not an independent checkpoint readback: production integration must obtain it from the existing verified owner plus its full member manifest, and obtain the loaded context from the actual registered loader.
