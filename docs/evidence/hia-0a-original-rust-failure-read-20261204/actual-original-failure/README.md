# Original 0a/c379 GHA campaign: retained start failure

This evidence preserves the original failed common-candidate campaign. It does not mark it successful and does not replay its unresolved native job.

## Exact original identity

- Runtime source: `0a7727ea05da105dc13269b87c437d8f38c682f3`.
- Hepta source: `c3796719e1a57028d33ae3de28a67a39c14466d1`.
- Original run: [47337595887](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47337595887).
- Original installed-rust-native job: [145072906649](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47337595887/job/145072906649).
- Original artifact: 15857842852, 3013470386 bytes, SHA256 `63acacaca4ccc34015141e8eaaf940503d960c6c0845ff6d1bfa3cb8b8c81160`.

The original outer, native-campaign and acceptance reports all remain `HOLD`. The GHA campaign is different from the AI395 campaign that stopped earlier at strict host-key verification; those observations are not interchangeable.

## What actually happened

The original acceptance report records successful public-default and explicit-false builds, installs and source rebuilds. It also records successful ordinary native Worker installation with nineteen installed roles. Its four prerequisite commands exited zero. The ordinary Worker installation took 1642552118426 ns within its original 3630-second command budget.

One real MCP session then completed initialize and tools/list. It listed eleven HIA tools and three history/usage tools. Its next 137 calls were all `hia_describe` with exactly `{"section":"manifest"}`. Every response referred to the same request ID, request digest and native job, and every response remained `accepted`. There is no completed discovery result in this original transcript.

This was not a missing client retry loop. The retained native lifecycle observation has null starter UID/PID/nonce/kind/identity/invocation fields. The observed user unit has `LoadState=not-found`, `ActiveState=inactive`, `SubState=dead` and no invocation ID. Those observations do not establish whether a child briefly started and disappeared or never started.

The subsequent original cancellation command exited 65 in 65074799 ns, with zero stdout and stderr bytes. The original report retains that cleanup error. The complete 7908-entry archive directory contains no independent owner-state/worker-state or native-job terminal files. A clean terminal outcome cannot be inferred.

## Exact bytes and independent readback

The frozen read-only workflow at `bcff5546192879c7526d2f53d0c3b0eb0b88da29` ran once in [47370544867](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47370544867), job 145171935692. It downloaded the original artifact, checked its original metadata and complete 3 GB SHA256, enumerated all archive entries, and opened only report/terminal metadata and stdout/stderr members.

Its exported artifact 15859264185 is retained here as `original-selected-reports.zip`: 791109 bytes, SHA256 `843fada4db6cae0a5642ab8f59b63fb2fdd540360bf49adcedf3e7e1c549543b`. All 135 export members were independently read, CRC checked and hashed locally. All 132 selected original files, totaling 2783007 bytes, were joined to the frozen export receipt using full size, SHA256 and Git blob identity. Original numeric JSON bytes were not reserialized.

The complete original acceptance report is also available directly: 918234 bytes, SHA256 `d5a22c3f953710b5a47ff7025ea13719909d4856608f23db07f6663b12f2b8e0`. `LOCAL-READBACK.json` records every exported file. `FIRST-CAUSE-REVIEW.json` provides a bounded independent interpretation and pins each original control/report used.

Source and executable archive members were listed but not opened. This reader executed no native target, MCP call, SSH or systemd operation. It does not establish final loaded bytes, eleven completed HIA tools, adoption, rollback, cold recovery, current-main qualification or whole-native delivery.

## Retained alternative read failure

A parallel Mac read used the existing authenticated GitHub CLI only to read the same artifact. Metadata succeeded. Its archive download hit its original 720-second child deadline after 20430848 bytes; the exact child was killed and reaped, and the 900-second outer job reported failure. Its original launch, authoritative terminal status, streams and download receipt are retained. It was not retried or described as a successful full read. These tool-response text captures preserve the returned text with a final newline.

The now-queued follow-up workflow at `28a3c595e98884a7b70e00d2a7a26622c6d57f48` is limited to the two already pinned original control stdin records. It is read-only and does not replay the original unresolved request. Product changes require a concrete explanation of this start failure or a separately identified, bounded diagnostic on a newly frozen candidate.
