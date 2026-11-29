# Fixed affine regenerative boundary compiler

This isolated, dependency-free Rust package compiles the optimal intervention
boundary for the three original Hepta Neuron #6739 reference tasks. It makes the
known-law analytic structure usable as a bounded native proposal/reference
backend. It does not estimate an unknown transition law or edit an arbitrary
neural checkpoint.

**Current status:** native qualification passed at source
`ebf050bb08b67650eb81809bfce196ce260e9b2c` in hosted
[run 46265271282](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46265271282):
format, all-target check, Clippy with warnings denied, five tests, release build,
and all three native fixtures. The first run's formatting failure remains in
`evidence/NATIVE_ATTEMPT_1.json`; the successful run, exact output, and generated
Cargo lockfile are retained separately. The V8 results are independent reference
evidence. Full-runtime and model-quality qualification remain separate.

## Admitted problem

The active state follows dY = mu dt + sigma dW. Active reward is gain*Y -
maintenance, discount is rho > 0, an intervention costs K > 0, and the process
restarts from fixed log-state a after a deterministic refractory interval d > 0.
Both active dynamics and running reward are paused during that interval. The
reset is absolute, not a relative multiplicative move.

The package preserves the original source domain:

- |mu| <= 2, 0.05 <= sigma <= 2, 0.001 <= rho <= 4.
- exp(a) must be finite and strictly positive.
- 0 < d <= 2, gain > 0, maintenance >= 0, K > 0.
- The scalar residual must be strictly negative at a - 8 and strictly positive
  at a - 0.0001. A root outside this original bracket is rejected, never clipped.
- Inputs and derived arithmetic must be finite and representable.

The three fixture values come from
[hepta-private-ci #6739](https://github.com/TrillionniumFoundation/hepta-private-ci/pull/6739),
original `attempt003`. The original run's five source SHA256 values were recovered
and checked independently. In particular, the original 7,508-byte
`regenerative.py` has SHA256
`551bdc384257ab0ae510903165b580c50e761410777480989406395750a71ae1`;
the later 10,216-byte PR-head version must not be substituted silently.
The decay and first-hit formula ASTs are identical between those two versions.

## Compiler and work accounting

`compile(Parameters)` is pure: it receives numbers, performs no file or process
operation, and returns an immutable solution or a typed failure carrying the
number of residual evaluations and bisections already consumed. There is no
neural training optimizer, neural forward, parameter edit, or automatic deployment.
The bounded scalar root finder still performs and counts numerical work.

The compiler uses a cancellation-resistant decay root, `expm1` residuals, strict
bracketing, and at most 256 midpoint evaluations. An F64 zero residual or adjacent
floating-point endpoints terminates the solve. The returned residual/derivative
ratio is a numerical estimate derived from an exact-arithmetic inequality; it
is **not** an interval-arithmetic guarantee.

The fixed executable checks the original three tasks and 24,579 state samples.
It emits JSON only after all fixed comparisons and both QVI regions pass. Its
separate test module covers source fixtures, law-domain rejections, a missing
interior root with charged endpoint work, extreme arithmetic, and stable
negative-drift decay. All five native tests passed in the first hosted CI attempt.

## Independent reference result

| Task | Boundary | Reset value | Boundary difference | Reset-value difference |
| --- | ---: | ---: | ---: | ---: |
| 0 | 0.546649206678534 | 2.6288942060276104 | 0 | 8.88e-16 |
| 1 | 0.14857937414030653 | 0.725914208368853 | 1.11e-16 | 0 |
| 2 | 0.651849185314199 | 12.43844897342973 | 0 | 1.78e-15 |

This reference was executed in the code-mode V8 runtime, separately from the
unavailable local Rust executor. It evaluated 177 residuals across the three
tasks and checked 24,582 active/stopped samples, including the active-side limit
at each boundary. Its maximum active ODE residual was 4.28e-15; the minimum
obstacle gap was -2.22e-16 from floating-point arithmetic. All three stopped-region
residual maxima were negative. No new training, model forward, or edit occurred.

The original Python study already performed its nine L-BFGS fits and Bellman-grid
comparisons. This package does not repeat or count those historical fits as new
work, and matching an analytic reference is not a model-quality improvement.

## Native qualification

The first native executable matched the source boundaries within 2.23e-16 and
reset values within 1.78e-15. The maximum active ODE residual was 4.28e-15; every
sampled obstacle gap was nonnegative and all stopped-region residuals were
negative. It consumed 179 residual evaluations and sampled 24,579 states.
The Rust test suite separately repeated the source checks; this is not free work.

`.github/workflows/affine-boundary-qualification.yml` checks out the exact PR
head with read-only permissions, installs Rust 1.95.0, generates the
no-dependency lockfile, and runs offline locked check/test/Clippy/build plus the
fixed executable. It has a ten-minute cap, preserves gate failures independently,
and retains source-bound output. The first run failed only formatting; the
second run passed every isolated gate. Its native result matches the first run,
and its exact output SHA256 is
`fbe6311d812b93af88b232b7d98864d9baa1fb1c8b48fb1a1897268a64f7402f`.
The full runtime release gates in AGENTS.md are separate and remain open.

The package is not a production MCP route. Integrating it requires an admitted
semantic profile, server-owned inputs and objective, parameter mapping,
transaction ownership, fresh task-value validation, and the existing rollback
boundary. A caller-supplied mathematical law cannot stand in for a calibrated
market law. The global-optimality statement below is confined to this admitted
known-law intervention problem.

See `THEORY.md` for the proof and numerical limitations.
