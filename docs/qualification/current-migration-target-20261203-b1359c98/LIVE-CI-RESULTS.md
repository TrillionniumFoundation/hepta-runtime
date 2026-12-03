# Live CI on the corrected current-target source

Both source gates passed on exact head `f737e28f5dafa862b5993f246074e224c87b61d1` (tree `9b52bb9d96cc6f96ff5f4ecbdff1a2aab8bb187e`). The complete job logs and machine-readable reports are retained next to this file.

| Gate | Actual invocation | Outcome |
| --- | --- | --- |
| Current and frozen migration targets | [47090816884 / 144198949665](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47090816884/job/144198949665) | PASS; 22 original controls and 23 current controls; both real target gates completed |
| Original historical source custody | [47090816608 / 144198947779](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47090816608/job/144198947779) | PASS; all six original stages and 7 + 9 + 12 original controls |

The migration job ran from 10:55:11 to 10:55:35 UTC, within its original five-minute limit. It independently checked out candidate, current main `0d649648`, frozen target `d3d75c30` and historical comparison `a0dcdda1`. The current result verified Git identity, complete source custody, frozen and historical checkouts, and complete terminal readback. It reports 476 current source/dependency files, 136 target handlers and 125 historical handlers.

The historical source job ran from 10:55:10 to 10:58:51 UTC, within its original ten-minute limit. Its output binds source-map v5, the operator cwd source pair, and the complete new workflow inverse map. Frozen original authorities and all original controls remain in force.

## Separate outcomes retained

The earlier ROG source-control checkpoint passed 22 + 21 + 42 + 16 controls in 5.977390 seconds. Its own original historical campaign `1a23b7be740-e37d-41d3` later ended with timeout/exit 124 and an empty inner RESULT.json. It is a failed attempt and is not replaced with the CI result.

ROG source-checkout reconstruction `1a23b7d5366-e37d-41f2` returned unknown. Later read-only observations found neither its remote job directory nor its exclusive task guard. That unknown invocation remains recorded without replay. The successful independent checkouts above are the separately identified CI job.

## Remaining scope

The original native and Rust CI invocations continue separately on their exact source heads. This evidence closes the current-target source gate and the original historical source gate only. The current report retains zero qualified native production handlers and false behavior/replacement/activation flags. The installed common-candidate MCP, adoption, rollback and cold recovery milestone still requires its own actual acceptance run.
