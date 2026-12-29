# Cross-host scheduling proof records

We ran the three [proof service trials](PROVED_SCHEDULE.md) on a second
x86-64 Linux host using the same HIA compiler and Python checker sources.
The solver reported version 4.13.3.0 on Intel Xeon and 4.15.4.0 on AMD
Ryzen. The archived examples have the same Core inputs, checked edits,
observation, query digest and unsat result on both machines.

| Script | Xeon | Ryzen | Scope per host |
| --- | --- | --- | --- |
| Independent | [record](proof-trial.json) | [record](proof-trial-ryzen.json) | 128 requests |
| With object selection | [record](proved-schedule-trial.json) | [record](proved-schedule-trial-ryzen.json) | 60 requests |
| Boundary | [record](proof-boundary.json) | [record](proof-boundary-ryzen.json) | 8,192 operations and two arbitrary 64-bit inputs |

The [comparison](compare_proof_archives.py) checks each displayed example's
proof envelope and solver configuration against the archived digests and
the current service source. It expects the listed solver versions, different
transcript hashes and exact equality of all remaining fields. Each boundary
run also requires matching JSON and MCP transcript hashes within that host.
The shorter trials summarize sessions. The summaries cannot recover every
request from a transcript digest.

```bash
set -eo pipefail
python3 -IB compare_proof_archives.py | cmp - proof-archives.json
```

This command compares archives only. Follow the [original instructions](PROVED_SCHEDULE.md)
to execute the solver. Replaying a formula on two versions of the same solver
does not independently prove either solver sound. The claim is restricted to
the declared pure scalar return with sufficient resources.
