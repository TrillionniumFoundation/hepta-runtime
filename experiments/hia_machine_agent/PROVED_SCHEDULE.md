# Per-request proofs for HIA scheduling

An agent can use two local stdio services. [The independent checker](proof_server.py)
accepts two flat Core documents and an edit declaration. It requires no compiler.
[The scheduling adapter](proved_schedule_server.py) adds the same check to
[the existing scheduler](schedule_server.py). It retains the original tools and
leaves the existing entry point unchanged.

**Proved observation.** For the accepted pure scalar fragment, given sufficient
resources, both blocks return the same word for every tuple of typed inputs.
This starts after flattening and ends at the edited Core. The proof excludes
the frontend, inlining, machine-code emission, loading, execution, timing and
resource usage. The checker implementation, SMT translation, solver and host
remain trusted. The service does not execute a submitted function or adopt a
choice.

## Try a proof without a compiler

Use Python 3.12, jsonschema, MCP 1.29.0 and libz3. Set `ROOT` to a Hepta
checkout at [acecb119](https://github.com/TrillionniumFoundation/Hepta/tree/acecb1191146c157c55ecd08a1c08fc1b8ba09a6).
That version includes the [scope and proof of the edit relation](https://github.com/TrillionniumFoundation/Hepta/blob/acecb1191146c157c55ecd08a1c08fc1b8ba09a6/examples/hia_selfhost_capacity/live/SCALAR_EQUIVALENCE.md).
Run these commands from this directory.

```bash
set -euo pipefail
python3 -IB proof_server.py --hepta "$ROOT" --transport json <<'JSON'
{"tool":"hia_scalar_prove","arguments":{}}
JSON
python3 -IB proof_trial.py --hepta "$ROOT" | cmp - proof-trial.json
python3 -IB proof_boundary.py --hepta "$ROOT" | cmp - proof-boundary.json
```

For MCP, start the same program with `--transport mcp`. Call
`hia_scalar_prove` with `{}`, then pass `result.example` unchanged.
For an actual edit, replace `before` and `after` with the exact UTF-8
Core JSON strings. Supply the following fields.

| Mode | Required plan | Accepted target |
|---|---|---|
| `schedule` | All zero-based IDs in dependency order | Exactly that permutation |
| `prune` | Omit `order` | All and only the dependencies of the return, in source order |
| `schedule_prune` | All IDs, including the unused operations | Exactly the live rows in the requested order |

Unusable orders fail before the solver query. In the guide the last operation
depends on row 1. Order `[2,0,3,4,1]` fails even though both rows 4 and 1
would disappear. Orders `[2,0,3,1,4]` and `[2,1,0,3,4]` both pass and produce
the same final Core. Their intermediate Core and proof identities differ.

## Use the checked scheduling path

Set `F` to the FRAMES compiler accepted by the original scheduler. This
experiment requires Linux x86-64 and the original scheduler dependencies.
For a live MCP client use the first command. For a complete scripted trial
run the second command separately.

```bash
python3 -IB proved_schedule_server.py --hepta "$ROOT" --compiler "$F" --transport mcp
python3 -IB proved_schedule_trial.py --hepta "$ROOT" --compiler "$F" | cmp - proved-schedule-trial.json
```

1. Start with `hia_schedule_options` and `{}`. Submit the example to read
   the graph. A stack or text limit can exclude all choices while leaving
   the graph and checked candidate records available.
2. Submit a complete order. Each plan includes `scalar_proof` alongside
   its independent size and stack checks. The ordered baseline is proved
   as an identity permutation. A solver answer other than `unsat` cannot
   produce an offer.
3. Repeat the request with an eligible `choice` in `hia_schedule_object`.
   Every plan is recomputed and the chosen result is reconstructed. The
   adapter checks the proof again on the reconstruction. Each request has
   a separate proof collection. Only a matching receipt returns a result.

The offer digest covers the request identity and all plan proofs. On a
combined edit, the source, intermediate schedule and pruned target must
match the two original edit receipts. A choice for a different order is
stale even when that order changes only the eliminated instructions.

## Read the evidence

- `check.source` and `check.target` cover the exact Core bytes passed to
  the proof step. `before_core_sha256` and `after_core_sha256` identify the
  canonical Core documents. The same document can have different input
  bytes because of JSON key ordering.
- `check.order` covers all operation IDs. `check.retained` covers the
  surviving IDs in order. `scheduled_core_sha256` covers the intermediate
  Core in the combined mode.
- `query_sha256` covers the full QF_BV query, excluding the separate solver
  timeout option. `identity.solver_config_sha256` identifies the reported
  solver name, version, logic and timeout. It conveys no binary attestation.
  `proof_sha256` covers the compact, sorted JSON proof with that field
  omitted. A digest alone proves no theorem.

| Trial | Observation on the recorded host |
|---|---|
| [Independent service](proof-trial.json) | 128 requests in four fresh sessions. Each had one guide, 17 proofs and 14 refusals. |
| [Scheduling adapter](proved-schedule-trial.json) | 60 requests in four fresh sessions. Each had one guide, four option calls covering 14 plans, six object requests and four refusals. |
| [Boundary](proof-boundary.json) | The same 8,192-row case passed over JSON and MCP. Both refused the final dependency inversion. The complete query contains 929,572 bytes and covers two arbitrary 64-bit inputs. |

The [boundary trial](proof_boundary.py) also checks seven inconsistent orders
or edit receipts. It simulates `sat` and `unknown` only for two additional
refusal checks. The positive path uses real Z3. The [standalone](proof_trial.py)
and [integrated](proved_schedule_trial.py) trials use two cold JSON and two
cold MCP sessions each. The archived solver version is 4.13.3.0. A change
of solver identity changes proof, offer and transcript digests. Record a new
report under that identity before making comparisons.
