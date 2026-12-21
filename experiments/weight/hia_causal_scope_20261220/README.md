# HIA causal scope and behavior context for weight editing

This addition prevents an Agent from spending an edit budget on parameters that cannot affect its stated objective. It binds the edited parameter set to the actual model family, complete checkpoint, forward graph, data, numerical profile and objective before asking the native HIA kernel for an influence closure.

**Observed result:** the six adapter tensors in the inspected Laya checkpoint do not form the six Hepta Neuron research modules. Under the fixed inference and evaluation context, ACT-only changes cannot change raw PRICE Brier or the predictive utility fed by that Brier. PRICE changes can change the ACT confidence inputs despite the use of detach.

## Delivered components

| Directory | Contents | Status |
| --- | --- | --- |
| native | HIA source, deterministic generator, builder, exact compiler-source restoration and native receipts | Actually built and executed on Linux x86-64 |
| context | Typed host adapter, JSON schemas, tests, real binding integration and independent experiment reviews | 33 tests on the independent host oracle and the same 33 tests on actual HIA |
| laya | Source-bound checkpoint/tensor/graph identities, metric correction and mathematical review | Real graph and component identity verified; complete evaluation context remains incomplete |
| owner_projection | Rust verifier of the original archived native owner patch/restore pair and complete edited-member handoff | 18 distinct actual-evidence functional cases passed; not a live service call |

The native kernel implements the influence computation. Python supplies the current compiler bootstrap, model-context adapter, build orchestration and independent tests. This is a research component for HeptaRuntime; it does not claim that the running Rust MCP service has a fully wired new model loader or that the entire subsystem is HIA self-hosted.

## Actual Laya graph

```mermaid
flowchart TD
  E["Encoder and decision head"] --> P["Raw PRICE"]
  E --> A["ACT"]
  P --> A
  P --> S["Served PRICE"]
  C["Fixed PRICE calibration"] --> S
  P --> U["Raw Brier predictive utility"]
  N["External native neuron"] --> B["Bootstrap comparator"]
```

The graph is fixed-profile inference. Re-fitting PRICE calibration adds a dependency from raw PRICE to the calibration profile and requires a different binding. An edited adapter also needs a valid new candidate/profile identity. The native neuron here feeds a separate bootstrap comparator; it is not an internal module of Laya.

The graph is conservative: reachability means that a change may influence a grouped observable. It neither guarantees that the observable changes nor establishes a model-quality gain. Unregistered claims such as global NDU or realized profit are rejected.

## Exact native contract

`uint64_t wsp_scope8(uint64_t graph, uint64_t changed, uint64_t claimed)`

- There are at most eight explicit nodes. Byte i of graph contains the outgoing dependent bits for prerequisite i.
- Both masks must be nonzero and use only the low eight bits. Invalid masks return bit 63 alone.
- A valid result contains the self-inclusive least transitive closure in bits 0–7 and the unreachable claimed nodes in bits 8–15.
- Eight synchronous monotone rounds cover every simple path in the eight-node graph. A full proof and fixed-context invariance theorem appear in `laya/CAUSAL_SCOPE_REVIEW.md`.
- The wire graph is a canonical decimal string. The real graph value, `36028797287412742`, exceeds JavaScript's exact integer range. The host rejects numeric JSON graph fields and rejects Python bool, float, negative and overflowing arguments before ctypes conversion.

## Native validation and reproducibility

The native artifact is 23,328 bytes. Its SHA-256 is:

`faac0e0cc2f04fee9599ea0aa6555279cc0becf89fcfe011f1dd88e1794a0f49`

The HIA source SHA-256 is:

`b443a9c73707ae1c53c39c0dfec1065bda59637a7ad764bda6639e19bde36766`

Actual validation covers 25,088 exhaustive three-node graph/mask cases, 4,096 seeded eight-node cases, 54 invalid-mask cases and 54 boundary cases: **29,292 cases per build**. The same artifact and canonical Core were reproduced from a clean 52-file source closure. These are the same cases executed against two builds, not 58,584 distinct cases.

The recorded compiler is identified per immutable Git blob and SHA-256. Seven imported files differ from the moving repository source inspected during this session, so the manifest deliberately does not label the installed compiler as that source commit. The first reconstruction attempts exposed missing identity/resource inputs and the original pyproject source-layout metadata; the final closure includes all of them. The clean reproduction receipt retains that history.

From this directory, use a new output directory:

```sh
python3 native/fetch_compiler.py --out work/compiler
python3 native/build_and_verify.py --compiler-root work/compiler --out work/build
python3 context/test_behavior_context.py --native-library work/build/wsp_scope8.so --native-sha256 faac0e0cc2f04fee9599ea0aa6555279cc0becf89fcfe011f1dd88e1794a0f49 --result work/context-native.json
python3 context/integrate_saved_laya.py --binding-dir laya --native-library work/build/wsp_scope8.so --native-sha256 faac0e0cc2f04fee9599ea0aa6555279cc0becf89fcfe011f1dd88e1794a0f49 --result work/laya-integration.json
```

The restoration helper can instead use `--source-root /path/to/existing/compiler`; every copied byte is checked. The network path uses public immutable GitHub blob APIs and may be subject to their ordinary rate limits. The recorded artifact identity uses GCC 15.2.0 as linker only; another toolchain must be separately rebuilt and qualified, with its own artifact identity. There is no C, Rust, LLVM or assembler code generation in the HIA kernel route.

## Behavior context and cache invalidation

The host requires the actual loader to supply the complete model family and checkpoint components, representation, Reset law, observation law, action map, objective, numeric profile, data manifest and dependency binding. Owner records must come from the existing verified patch/readback path; merely constructing a Python object does not establish that readback.

For Laya, source-to-target validation can replace the adapter component while preserving the base model. For a fixed-body model, an output-head edit can preserve conditional state dynamics while still changing actions and closed-loop state occupancy. A Reset or dynamics edit invalidates the affected state, transition, event, Belief, action and value caches.

The real saved Laya package lacks five complete evaluation identities and is intentionally rejected. Four actual HIA calls confirm the real graph's effect scope. No synthetic test identity is substituted for a missing real identity.

## Actual archived owner projection

The [owner_projection](owner_projection/README.md) crate verifies the original private Belief49 owner evidence, recovered through the official Library helper and pinned by its complete archive SHA. It derives all members and edits from both the real request and retained patches, rather than accepting a caller-supplied subset. The two actual owner records each contain two members and 49 edited F32 words; source, candidate and restored files are checked in full.

All 18 distinct functional cases passed on the real archived evidence, including omitted/added members, mismatched descriptors, source/target/inverse/parent disagreement, five-identity mismatches and duplicate JSON fields. The repeat after source-layout formatting is the same set, not 36 distinct cases. Original evidence files remained byte-identical. The public package includes only generic source, locked dependencies, input hashes and sanitized receipts.

This standalone verifier preserves the old five-field identity and correctly rejects substituting the new Laya dependency binding. It does not execute the live read_cohort entrypoint, recreate the historical journal's full execution-context request digest, recompute norm budgets, call a model or admit a new checkpoint. It checks pinned historical journal links and aligns saved budget metadata with the original request. Scope, quality and production admission remain false. The actual owner integration point is the read_cohort-backed EvaluationSubject in the separately pinned b87cdd research source; that source is not present in this branch's main-derived owner implementation.

## Model quality and deployment

A passing scope plan is a necessary precondition only. It always reports `model_quality_proven=false` and `production_eligible=false`. The existing model owner remains responsible for exact byte patching, readback and restoration. Independent evaluation remains responsible for model quality and end-to-end utility.

The accompanying [HCSN fixed-body study and actual Laya audit](https://github.com/TrillionniumFoundation/hepta-private-ci/tree/1f61a274498d7ee15244cdfa140c55f8865310f4/research/wsp_causal_scope_hcsn_20261220) in hepta-private-ci found that all 12 nonzero direct/Adam candidates lowered test accuracy relative to their original checkpoint. Converged gradient controls attained the same quadratic optimum as the closed-form solution on fit/development data. That negative result is not converted into a successful model repair.

No live trading weights, broker state, market feed or training service were changed by this component.
