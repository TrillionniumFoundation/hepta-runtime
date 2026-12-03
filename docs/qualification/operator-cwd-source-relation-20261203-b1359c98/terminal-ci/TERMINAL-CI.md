# Original #321 CI reached terminal success

This is a terminal observation of the original, unchanged CI invocations. The source head remains `4ab6bb6d10134057c512b24da5e38ed149008c97`; the source branch was not advanced to obtain these results.

## Native qualification scope

[Original native run 47084271053](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47084271053) completed successfully. Its [final join 144212499003](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47084271053/job/144212499003) emitted `{"checks": 405, "recipes": 81, "status": "PASS", "whole_runtime_replaced": false}` at 2026-12-03 11:52:34 UTC. All 11 original native partitions, the original collector, all 8 complete original recipe groups, the final filesystem/configuration/regex altered-evidence controls, final archive and artifact upload succeeded.

The original collector still has 15 minutes and the original final join still has 60 minutes. These are completed historical-source qualification inputs admitted by the explicit current-to-retained source relation. The source transport records `historical_admission_only=true`, `current_product_qualified=false`, `current_workflow_qualified=false`, and `historical_pass_relabelled=false`. The terminal aggregate continues to say `whole_runtime_replaced=false`.

The final artifact is [15716020652](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47084271053/artifacts/15716020652), 4,064,172,615 ZIP bytes, GitHub digest `sha256:c7e4d0eb7619f284c51ba3a35a738fa6abaaab5be62bc8d37bcc064a286fe1c7`. This small checkpoint records its identity without copying the archive.

## Current Rust source and prospective merge

[Original Rust run 47084271199](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47084271199) also completed successfully, under the unchanged 150-minute per-job budgets:

- [Exact source job 144175997975](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47084271199/job/144175997975) actually checked out `4ab6bb6d10134057c512b24da5e38ed149008c97`.
- [Prospective merge job 144175998323](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47084271199/job/144175998323) actually checked out `a7d138069f2d57cb99dc138687bb0ab00f845562`, merging that source into the existing R6 base.

Each job completed 2,685/2,685 all-feature tests (44 original skips) and 2,643/2,643 no-remote-filesystem tests (32 original skips), with no failures. Each completed its release build and real release JavaScript MCP cancellation, same-owner recovery and owned cleanup. The exact-source job additionally completed its original parser/syscall-denial and independent ZIP writer checks. Complete GitHub job/step metadata and exact head identities are in `terminal.json`.

## Portable text and limits

`native-final-join.log` is the complete final native job log. Rust files are explicitly numbered excerpts: all identity/summary/error/cwd-relevant lines and the complete release-build-to-EOF section. The original full Rust logs remain at their job URLs; their full UTF-8 byte counts and SHA256 digests are retained in `terminal.json`. Excerpts are not described as complete logs.

This does **not** close #325's separate cancelled collector at source `f737e28f5dafa862b5993f246074e224c87b61d1`. That original cancellation remains retained. This checkpoint makes no fresh common-installation, 11-tool HIA MCP, restart/rollback, or current whole-runtime replacement claim.
