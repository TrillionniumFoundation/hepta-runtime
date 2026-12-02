# Explicit Bellman envelope selector

This generic source profile adds a deterministic control program to an immutable renewal model. It is a research transaction and value qualification interface. It does not install a live policy or edit the original neural network.

## Source and architecture

The separate F64 carrier contains the original 4324 words, a frozen 147-word reference head, and a discrete selector. Its schema explicitly binds the reference program to the original native body, the frozen Q head, and the two terminal scores `1 - 2 * bank[7]` and `2 * bank[7] - 1`. It does not apply the learned Belief sigmoid to those reference terminals.

The reference checkpoint may differ only in Q147. Before any transaction its exact represented displacement must satisfy the existing original Q radius and coordinate box. This reference is then immutable in both the neutral and active carrier. The transaction changes only the structural selector from exact positive zero to one. That one word is an architecture switch, not a claim that a single neural weight learns an optimal policy.

Selector zero invokes the original six-score function directly, including the original Belief output. Selector one executes the fixed-envelope action rule below. It does not fabricate scores to make its selected action look like a neural argmax.

## Fixed-envelope construction

The native model and public schedule reconstruct the complete positive-support causal State graph. No caller graph, hidden representation, posterior, score, action table, or certificate is accepted. States retain their complete histories and represented charge words. The planner explicitly permutes native discovery indices into a strict topological order.

For the exact nominal point-law, let `V0` and `V1` be the two fixed policy values and define `L(s) = max(V0(s), V1(s))`. An action is eligible when `Q_L(s,a) >= L(s)`. The controller retains the reference action if eligible; otherwise it takes the baseline action.

Eligibility is nonempty. A policy attaining `L(s)` supplies a witness because every child envelope is at least that policy's child value and every branch weight is nonnegative. If the reference action is ineligible, the reference cannot attain the envelope at that state, so the baseline action is a witness. Reverse induction then proves that the selected policy dominates both fixed policies on the supplied finite graph. Row normalization and a contraction assumption are not needed for this finite weighted-DAG argument.

The point-law interprets the native branch and fee words exactly and uses exact dyadic arithmetic for the terminal reward `+/- (2 * native_endpoint_word - 1)`. It performs no renormalization. Bounded exact signed dyadics and the generic finite-DAG evaluator are reused; resource or deadline refusal is an incomplete evaluation, never an infeasibility proof.

## Value qualification and inverse

The exact point-law construction supplies a proposal. The existing outward interval policy-difference arithmetic separately checks the selected policy against the original policy and against the frozen analytic reference. It keeps shared posterior correlations and every unresolved interval. It does not clamp a nominal zero to an interval proof.

Both comparisons require noninferiority at every State. Strict uniform-cohort mean gain, after separately declared one-time reference import and structural costs, is required only against the original policy. The reference comparison has no strict-gain requirement.

`weight_artifact_bellman_selector_guard` has read-only `plan` and research `roundtrip` operations. Roundtrip uses the unchanged standard artifact owner, authenticates the candidate, evaluates the complete requested cohort, publishes the canonical inverse on ordinary evaluation success or failure, verifies every restored byte and the original base, and freshly replays the full requested cohort with selector zero. Retained ownership covers cancellation of the caller; process-crash compensation is not claimed.

The profile uses one shared 30-second deadline, at most two schedules, 4096 States per schedule and 8192 total States. Its exact arithmetic permits at most 32768 magnitude bits, absolute exponent 32768, three million operation attempts and 150 million limb iterations per evaluation. Generic artifact edit limits are unchanged.

The explicit-config research example exports complete native reference rows and exact per-state envelope witnesses for independent qualification. Its output limit is 64 MiB; the MCP response limit is unchanged.

## Limits

The graph and values describe the supplied model law. They do not authenticate an external environment, constitute an independent holdout, or establish real-market improvement. The reference and selector are an explicit architecture extension rather than a same-architecture neural edit. Recurring graph planning, representation, and action-selection costs are reported as uncalibrated and are not silently inserted into the task objective. The interface does not claim global neural realizability, global NDU optimality, or production eligibility.

Only generic implementation, interface documentation, and self-contained synthetic controls belong in this directory and its source changes. Actual checkpoints, schedules, measurements, source identities, and execution receipts are kept outside the source repository.
