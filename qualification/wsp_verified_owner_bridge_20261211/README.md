# Actual private-ci owner bridge qualification

This qualification compiles the original
`../wsp_owner_epoch_20261211/host_adapter/verified_self_evolution.rs` against
the **real** pinned `hepta-private-ci` crates. It does not copy their types or
replace their signature verifier. It closes the previously documented compile
gate; it does not install a host policy, register an MCP tool, or attach to the
live trainer.

## Exact sources

- Runtime parent: `07221bc120a7531a380a2caaf49dbbda624ad5c9`, which includes the
  mandatory complete `frozen_base` identity. The owner and Laya basis source
  semantics are unchanged by this qualification.
- Private-ci: `ec70fb3a26f3639112c0467bbd89fc0006bdef36`, a detached, clean,
  sparse checkout of the actual dependency closure. No source patch is applied
  to that repository. `evidence/dependency_identity.json` records the actual
  packages, selected source identities, features and checkout status.
- Rust: `1.95.0`. `Cargo.lock` freezes registry dependencies; the runtime's
  existing vendored `ruzstd` patch is repeated at the qualification root because
  Cargo does not inherit dependency-level patches.

The fixture adapts public API examples from these pinned private-ci files:

- `codex-rs/hepta-agentd/src/cross_owner_terminal_test_owners.rs` for signed trust
  activation and the durable sole ledger writer.
- `codex-rs/hepta-intelligence-eval/src/closure_tests.rs` and
  `longitudinal_time_tests.rs` for frozen cross-fold plans and virtual-clock
  signed longitudinal evidence.
- `codex-rs/hepta-intelligence-eval/src/self_evolution_selection.rs` for the
  actual public preparation, selection and rollback admission functions.

## What the rejection tests exercise

The fixture uses a real root signature to activate a synthetic trust domain,
then uses `LedgerWriter` with a separate durable witness to admit independently
signed decision and outcome records and to freeze a signed dataset. A signed
generator plan, observer window record, evaluator bundle and independent selector
produce an opaque token through the genuine public APIs. Private token fields
are never constructed. The `trusted-inprocess-eval` feature is not enabled.

Five tests cover:

1. A genuine token remains `DENY_ALL` and still requires both a complete
   authenticated host plan and a separate, current final-use authorization.
2. Expired evidence, time before admission and a changed real verifier trust
   digest reject before reaching the host plan.
3. Wrong transition kind, epoch, parent or candidate adapter, objective or
   dataset reject before reaching the host plan.
4. A modified selector signature or a signature for a different payload cannot
   construct an opaque token.
5. Real rollback tokens require a fresh current signature, advance generation
   to 3, bind the exact predecessor, and also require the complete host plan.

All clocks, keys, data values, claimed intervals and model identities in these
tests are explicitly synthetic. The fixture exercises typed admission and
cryptographic checks; it is **not** an independent evaluation of Laya, a proof of
model improvement, an observed future-calendar experiment, or production trust.

`MissingHostPlan` always rejects. There is no accepting full-plan mock and no
successful owner publication in this test suite. A different complete base with
the same adapter cannot be authorized by the adapter-only selection receipt:
that case is refused by the mandatory host-plan gate. The owner and basis
schema-v2 tests separately enforce base equality through snapshots, cache and
optimizer tokens, preparation and exact predecessor rollback.

## Remaining integration boundary

The existing private-ci token signs the frozen CrossFoldPlan digest but its
public schema does not itself contain the full owner tuple. A real host must
verify, from its authenticated archived plan and independent evaluation records,
the exact adapter and **complete frozen base**, predecessor epoch and snapshot,
encoder/tokenizer/config, ordered input bytes or tokens, serialization and
numerical environment, state schema, decoder, objective, dataset, evaluator
program, metric schema, cost model and transaction kind. Rollback additionally
binds fresh regression evidence and exact new generation.

`FullFrozenOwnerPlanVerifier` and `FinalOwnerUseVerifier` remain mandatory trusted
host capabilities. This qualification supplies no permissive implementation of
the former and no production implementation of the latter. It does not claim
that an opaque digest proves evaluator independence or that the 643 MB base was
loaded by the isolated adapter owner. The real loader must verify its actual
opened base contents. No main/hia branch, control permission or live strategy is
changed.

For NDU, the frozen evaluator must recompute the full continuation program and
induced actions under the declared utility and cost semantics. Fixed-Q residual
or action stability is not an end-to-end result. Any alternative path-utility
profile requires a separate, explicitly identified objective.

## Reproduce

From this qualification directory:

```sh
python3 prepare_deps.py
cargo +1.95.0 test --locked --manifest-path Cargo.toml -- --test-threads=1
cargo +1.95.0 clippy --locked --manifest-path Cargo.toml --all-targets -- -D warnings
```

The dependency preparation is sparse and pinned, refuses to replace an existing
different or modified checkout, and writes only the ignored `deps` directory.
The recorded local runs use `--offline` after those genuine sources and registry
packages have been fetched. `evidence/validation.json` gives the exact observed
results and boundaries; initial attempts remain in the evidence directory.

This is a targeted bridge qualification, not a whole private-ci workspace build,
all-runtime release CI, deployment validation or a live host-authority test.
