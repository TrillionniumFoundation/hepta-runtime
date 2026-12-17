# Paired complete-episode NDU validation with an HIA arithmetic core

This package adds a bounded, adaptive statistical gate to the existing HeptaRuntime weight editor. It is designed for **fresh simulator episodes**, after a complete candidate checkpoint has been frozen. The complete episode score must implement the declared task objective, including its relevant costs. Its native HIA core decides the exact integer acceptance inequality. The Python reference harness owns this research experiment's snapshots, seed generation and receipts; existing HeptaRuntime artifact ownership and rollback remain the integration points.

This package does not load the Pocket4 training model by itself. The retained integration runs use explicit synthetic software fixtures, not model quality or financial performance evidence.

## Existing functionality and the precise increment

The audited runtime default branch was `f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9`. These components already exist:

| Existing component | Existing scope |
| --- | --- |
| `weight_artifact_patch`, `weight_artifact_restore` | Full SHA pinned safetensors edits, exact prior bytes, immutable candidate and reverse artifact |
| Cohort editor | Multiple tensor edit cohorts and a shared exact norm budget in source; deployment catalog must be checked separately |
| `weight_linear_ridge_plan`, trust region planner | Supervised frozen-feature proposals, F64 numerical planning, exact F32 feasibility boundary |
| `weight_guarded_linear_patch` | Fixed-row score improvement, constraints, automatic inverse artifact and recovery verification |
| `experiments/weight/native_guard_journal_20261105` | Durable native intent/outcome and explicit process-interruption reconciliation; later than the older guard document |
| `experiments/weight/evaluation/paired_eval.py` | Frozen confirmation IDs, clusters and Brier bootstrap |
| `current100k_handoff.py` | Authenticated original outcome lineage and a fixed-family alpha allocation |
| HIA `bellman_port` | Eight existing caller/worker images; the document's public scheduling and complete handler flags remain unqualified |

The new increment is an **adaptive sequence of candidate comparisons against fresh, complete, paired simulator episodes**, with a campaign-wide error budget and a native integer decision kernel. It does not duplicate the existing fixed Current100k family or native patch journal.

Relevant pinned source documents:

- [Seven-part workbench](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/docs/weight-runtime/SEVEN_PART_WORKBENCH.md)
- [Mechanism controls](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/docs/weight-runtime/MECHANISM_EXPERIMENTS.md)
- [Native guard journal](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/experiments/weight/native_guard_journal_20261105/README.md)
- [HIA Bellman port ABI](https://github.com/TrillionniumFoundation/hepta-runtime/blob/f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9/hia/runtime_support/bellman_port/PORT_ABI.md)

## Statistical objective and assumptions

For candidate `j`, freeze the complete baseline and candidate checkpoints before drawing the new episode seeds. Within episode `i`, use the same exogenous randomness for both policies and compute

\[
D_{j,i}=U(\pi_j,\omega_{j,i})-U(\pi_0,\omega_{j,i}).
\]

The target is the mean complete-episode objective difference. `U` may include task reward, latency, observation/repair fees and a predeclared bounded risk penalty. A recursive nonlinear NDU functional does **not** automatically equal an expectation of this statistic; its adapter must derive the appropriate episode estimator before using this gate. The plan requires `aggregation="mean_complete_episode_utility"` to keep this scope explicit.

The substantive assumptions are:

1. Conditional on all earlier candidate results, the new seeds produce independent complete episodes from the intended simulator law.
2. The evaluator honestly executes both frozen checkpoints and the pinned objective.
3. The predeclared `utility_min` and `utility_max` bound `U` almost surely on the simulator's **entire support**. Checking the observed rows cannot prove that premise.
4. All rounds in the claimed family share the same budget owner. Starting another directory does not reset a scientific multiple-testing budget.

The reference harness enforces ordering, immutability checks, fresh random draws, exact sample count, a fixed objective identity, declared source-file identities and evidence checksums. It cannot establish external outcome authenticity or isolation from another process with the same privileges. The receipt reports these boundaries; there is no caller-provided `independent=true` switch.

Historical market rows must use the existing fixed-family evaluator, with its time order, dependence and completeness rules. Randomly assigning a seed to the 54 already-viewed Current100k labels does not make them unseen or independent. This package rejects a historical-row mode.

## Adaptive alpha allocation

Let the campaign's error budget be `2^-b`. For slot `j >= 1`, define

\[
m_j=b+\lceil\log_2(j(j+1))\rceil,\qquad \alpha_j=2^{-m_j}.
\]

Then

\[
\sum_{j\ge1}\alpha_j\le2^{-b}\sum_{j\ge1}\frac1{j(j+1)}=2^{-b}.
\]

Candidates may depend on previous results, but their next episode draw occurs after their checkpoint commitment. The per-round guarantee is conditional on that history. A union bound therefore controls the family probability of accepting any candidate whose expected score fails the minimum gain. No dependence assumption between different candidate rounds is needed beyond the per-round conditional validity.

The family default `b=5` is **3.125%**, not 5%. With 1,024 candidate slots, the largest exponent is 53. Failed, interrupted and invalid evaluations consume their allocated slot. No early acceptance or optional stopping within a candidate is implemented; the fixed plan's full episode count must finish. This bound covers only one immutable campaign. An external family ledger must allocate and accumulate budgets across different campaign directories, changed baselines or resets. Unlimited calls to `Campaign.create` do not inherit this single-campaign guarantee.

## Conservative quantization and exact HIA test

Choose integer scale `s`. Before evaluation, compute

\[
B=\lceil s(U_{\max}-U_{\min})\rceil\le4096,
\quad q_i=\lfloor sD_i\rfloor\in[-B,B],
\quad\gamma=\lceil s\delta\rceil,
\]

where `delta` is the minimum required mean gain. All decimals are parsed as exact rational numbers; no score is clipped after observation. The flooring is conservative: `q_i/s <= D_i`, and `gamma/s >= delta`.

Let `S = sum(q_i) - n*gamma`. The HIA function passes exactly when

\[
S>0\quad\text{and}\quad 2S^2>n(2B)^2m_j.
\]

For a false-improvement candidate, `E[D_i] <= delta` implies `E[q_i] <= gamma`. Hoeffding's bounded-variable inequality gives

\[
\Pr(\bar q-\gamma>(2B)\sqrt{m_j/(2n)})\le e^{-m_j}\le2^{-m_j}=\alpha_j.
\]

This is conservative because `ln 2 < 1`; it deliberately avoids floating-point logarithms and square roots in the acceptance decision. The quantization does not make a harmful candidate look better, although it can reduce power. The bound follows from [Hoeffding (1963), *Journal of the American Statistical Association*, 58(301), 13–30](https://doi.org/10.1080/01621459.1963.10500830), applied to the complete paired episode score, with the adaptive allocation derived above.

### Arithmetic bounds

`1 <= n <= 16384`, `1 <= B <= 4096`, `0 <= gamma <= 4096`, `1 <= m <= 64`. Positive and negative absolute sums are each checked against `n*B`, and their combined sum must also be at most `n*B`. All input-domain checks occur before multiplication.

The maximum positive excess is `2^26`; `2*S*S <= 2^53`. The right side is at most `2^46`. Intermediate values and rejected-bound comparisons also stay below `2^64`. Consequently the HIA `u64` wrap operations do not wrap on any admitted path. Invalid aggregate inputs return 2, rejection returns 0, and passing the arithmetic gate returns 1.

The HIA scalar function does not authenticate the origin of its aggregates. The reference reducer computes them from every complete retained episode. Runtime integration must keep that binding with its evaluator owner.

## Source and artifact binding

The experiment freezes the baseline bytes at campaign creation and the full candidate bytes before seed generation. Each attempt retains:

- The canonical plan, objective digest, baseline SHA and declared evaluator source/bytecode identities.
- An immutable candidate snapshot and create-once intent.
- The actual 128-bit random episode seeds, drawn after the intent is synced.
- The complete paired utility rows and their quantized differences.
- The alpha slot, exact HIA arguments, native artifact and qualification identities when used, observed costs, outcome and evidence hashes.

Seeds are drawn once as an independent vector. Any collision within the vector or with a prior vector rejects the slot without redraw or evaluation. This only shrinks the acceptance event; it does not silently condition a resampling distribution.

An exact completed retry authenticates snapshots and retained row/seed/intent bytes and returns the same receipt without new rollouts. An incomplete original returns `unknown_consumed`; it cannot be rerun under that identity or inferred to pass. New campaign and slot directory entries are synced through their parent directories; the slot entry and intent are synced before drawing seeds or running episodes. The tests verify that order, not behavior of every storage device during power loss. These are research experiment records. The already-qualified native artifact journal continues to own parameter publication, inverse artifacts and process-interruption recovery.

`NativeGate` requires the exact HIA shared library, an explicit expected full SHA-256, the `ndu_gate` export ABI and its qualification binding. It rechecks the artifact and qualification bytes before and after a campaign call. A Python lambda cannot be supplied as proof of native execution. Both the integer reference and the actual native function must agree. This binding is an execution record, not a formal proof of the entire HIA backend.

## Run

```sh
python3 -B -m unittest -v test_paired_ndu
python3 -B build_native.py --hepta /absolute/Hepta --output /absolute/new-native-build
python3 -B qualify_campaign.py --native-build /absolute/new-native-build --output /absolute/new-campaign-check
```

`build_native.py` uses the Hepta Python assembler and direct machine backend for build time, then GNU ld for linkage. It uses no LLVM, C code generation, Rust code generation or external assembler. The emitted HIA arithmetic kernel is executed through its SysV AMD64 ABI. The compiler is not claimed to be self-hosted in this run.

The adapter signature is:

```python
def evaluator(baseline_checkpoint_bytes, candidate_checkpoint_bytes, seed, objective):
    # Parse both immutable models; execute full paired episodes with the same
    # exogenous environment randomness; compute the declared utility.
    return {"baseline_utility": "...", "candidate_utility": "..."}
```

The current reference supports snapshots up to 64 MiB. Large transformer shards should remain in the existing runtime's immutable artifact store and use an owner-verified descriptor adapter. The plan's `soft_wall_seconds` budget is checked between and after callbacks and is recorded as a soft deadline. A hung callback requires the runtime's existing process deadline, and this Python layer provides no preemptive kill boundary.

All candidates within one campaign compare against its frozen baseline. A composite edit may be evaluated in full, but its total gain cannot be attributed to only its last changed tensor. For incremental attribution, run a predeclared comparison against the previous incumbent and allocate that comparison from the same outer statistical budget.

## Verification and current limits

The final source passes the 18 behavior/adversarial tests. They exercise exact threshold ties, no-op/harm rejection, full small aggregate enumeration, 64-bit invalid inputs, the alpha sum, seed collisions without redraw, interrupted slots, exact retries, request conflicts, changed checkpoint/row evidence, bounds refusal, objective isolation, parent-directory persistence before seed draws, and rejection of hostile numeric exponents before constructing arbitrary-precision rational values.

The compiled HIA gate passes 11,007 actual native/reference comparisons, including 10,000 random valid inputs and 1,000 full-width invalid inputs. The x86-64 shared artifact is 13,712 bytes with SHA-256 `6b364aeda8469bb1c5d7f6cc60177af93bd32bf82cb5deffcf6fd234f4213d18`. A separate integration driver executes the native gate on a passing synthetic candidate, a no-op and a harmful candidate, and verifies exact repeated receipts.

Earlier development attempts are not qualification: the first assembly used the wrong declared primitive schema, and the first reference fingerprint used Python marshal reference flags that could change as constant objects acquired references. The final source uses explicit v8 HIA assembly and a stable value encoding of evaluator code. Final qualification must be regenerated after any source edit because it binds the exact reference and HIA bytes.

Still needed for the user's complete system: the actual Hepta Neuron snapshot adapter, analytically justified utility support bounds, source-authenticated full rollouts on new data, hidden-state causal localization, edit proposal selection, a complete public native HIA tool route, deployment resource scheduling, and matched training/LLM/editor cost accounting. A successful numerical gate is one component of that system and is not an authorization to trade or adopt a model.
