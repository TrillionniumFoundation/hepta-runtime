# BANK7_ALL / BANK7_T6 executable development experiment

This package implements two predeclared typed readout routes on the original A model and the already exposed 32-world development cohort. It does not implement a B49 parameter edit, retrain a model, choose a new seed, or create a new environment graph.

## Execution order

1. Verify the source seal, the qualification receipt, interpreter and NumPy identities, the original 232-role manifest, the private ZIP, the parent checkpoint and three vendor source files.
2. Construct the original non-GRU Actor once per world. Call its original predict method exactly once per retained state, at most 15,066 times. Compare all six score words, returned belief and logit words, masks and first-legal-index actions to the original A observations. Reproduce the original combined representation digest in the original order: each state's mass words followed by its nine bank words.
3. Only after all 32 worlds pass, form BANK7_ALL and BANK7_T6. Each uses raw bank[7], with no clamping, renormalization, teacher substitution or new neural logit. The original Q and STOP words are unchanged. An out-of-domain active bank probability rejects the affected arm.
4. Evaluate each admitted arm on both original laws. Reuse retained A values, occupancy and risk. At most 128 candidate value passes, 128 occupancy passes and 128 original Bernoulli risk passes are permitted. No new A DP, graph construction, numerical oracle, hidden capture or solver is performed.
5. Preserve both arms, failures and all declared comparisons. The new development gate requires nonnegative primary mean change in each of four split/law groups, one strict group improvement, and nondecreasing CVaR5 and nonincreasing negative-payoff probability at all 64 roots. All-state changes are separately reported.

## Original machine gate

The original recording contains per-row scores, belief, logit and actions, but only a combined per-world mass+bank digest. The program reproduces that aggregate; it does not claim access to historical individual bank words. The captured bank values belong to this new admitted machine invocation. Equality of outputs does not establish a hidden activation identity, and no new H is requested.

Every baseline discrepancy stops candidate creation and preserves the partial capture and mismatch witness. There is no epsilon fallback. The current Python, NumPy, extension, loaded BLAS/libm/libc and CPU identities are recorded before the first forward; no full historical ROG-profile identity is claimed.

## Risk semantics

The unchanged risk.py evaluates the stored-posterior terminal Bernoulli payoff +1 or -1, less terminal charge. STOP pays minus terminal charge. Its mean is related to the primary stored-reward/stored-fee value through both expected fee-roundoff eta and terminal reward-roundoff correction. The runner retains these terms. This is a fixed finite-law risk calculation, not a claim about the unknown market law.

For BANK7_T6, earlier actions and all incoming occupancy entries must equal A. Exact retained-occupancy terminal-reward substitution must match each root value difference. A separate conditional terminal-direction FSD diagnostic is reported; STOP changes and unfavorable flips are not treated as certified FSD.

## Bounded qualification and actual execution

qualify.py contains ten synthetic cases: original-interface capture, one-word and representation-order rejection, typed routing, first-index ties, raw probability rejection, exact value/occupancy identity, two independent risk roundoff corrections, raw-versus-normalized probability, and acyclic/FSD boundaries. It imports no NumPy and reads no real input arrays.

The qualification is a separate unique execution under 1 CPU, 256 MiB address space, CPU 5 seconds, child alarm 8 seconds and a 10-second direct-child owner. The actual experiment requires its PASS receipt with this exact source seal and does not rerun the qualification.

The actual program has 1 CPU, 1 GiB address space, CPU 60 seconds, a 70-second scientific acceptance check, an 80-second alarm and a 90-second direct-child owner. The output filesystem must have at least 256 MiB free. A local or permitted remote binding must be frozen before execution. The source-only package does not authorize a second attempt after failure or UNKNOWN.

## Artifact scope and CI

The vendor definitions are selected by the same recorded AST interface; the parent artifact and physical transition tables remain unchanged. This is a research Python readout experiment. It is not a Runtime Rust build, a HIA implementation, the 22 Rust tests, or a substitute for repository CI. No production model or selected checkpoint is changed.
