# Original HTTP-only resume fixture execution

This checkpoint preserves the successful source custody, actual build, targeted execution, and the subsequent complete project gate without changing their results.

The original resume test completed in 6.834513585 seconds under its original 60-second observation and 3-second cleanup budget. All five original CLI executions and the two 1.1-second sleeps remained present. Recorded requests demonstrate exactly one GET /v1/responses with Upgrade: websocket followed by one POST for each CLI process. The existing production HTTP 426 fallback performed the transition; no production WebSocket retry or provider setting was changed.

The only complete project gate in this checkpoint remains HOLD. Durable Desktop job 1a23c7d2262-e37d-56ee returned test-run exit 100 after 341.809642253 seconds. Nextest ran all 402 tests: 395 passed (including the repaired resume test in 9.705 seconds), seven timed out under the original 60-second limit and one retry, and zero were skipped. The seven failures are both add_dir tests, both agents_md tests, both apply_patch function tests, and approval_policy::exec_bypass_preserves_never_for_auto_review_config. Their original outputs are retained. A later success cannot rewrite this result.

The entire 5,403-member candidate source inventory was equal before and after this gate. The task/parent/model/budget freeze and the active previously qualified CLI profile are unchanged. There were zero product model and input-count requests. This does not establish provider availability, hard-budget admission, capability isolation, or a maintenance trial result.

## Selected original files

archive-index.json enumerates all 41 selected original reports, complete stdout/stderr files, complete source inventories, and Git traces. The archive is 1,931,490 bytes with SHA256 98ece71d3e76f8c518607b8927ad62193ade9a7fd935320a381e0283e8bb90d9. The source-side reader verified every member, original mode, full SHA256, unchanged original metadata, gzip EOF, and CRC. The archive deliberately excludes the two retained prior ELF images (over 1.9 GB); their exact identities and original custody are in the included custody report and the images remain in the original owned directory. No binary was replaced by a report.

To recover the archive, decode archive.part000.b64 through archive.part080.b64 in index order, concatenate the decoded bytes, and require the complete archive SHA256 above before reading the tar. Each decoded part has a separate SHA256 in archive-index.json. All archive members retain their original relative names. The original failed gate report also appears directly for review.

The public helper's broader HTTP-only fixture repair is separate subsequent work. None of those future edits or results are implied by this checkpoint.
