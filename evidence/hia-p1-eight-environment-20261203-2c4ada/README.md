# Eight original maintenance environment controls

This evidence-only change preserves five original configuration tests executed with a private TMPDIR and three original sandbox tests executed with the C locale. All eight selected tests passed under their original source assertions and resource limits. The original failed full-project run is retained: **3,347 passed, 77 failed, two timed out, 15 skipped, 3,426 tests**. This record does not qualify the whole P1 project or any common installation.

## Exact scope

The five configuration cases used a private TMPDIR outside the original /tmp Git and configuration authority. Their source and assertions were unchanged. Their original result records five passed, 2,410 tests outside the selection, 4.608216696 seconds work and 0.000954409 seconds cleanup. The original /tmp/.git and /tmp/.codex identities were read before and after and remained unchanged.

The three sandbox cases changed LANG, LC_ALL and LC_CTYPE to C; their source, assertions, original 1,800-second work limit, three-second cleanup limit and 16 GiB memory limit were unchanged. They passed, with 3,438 tests outside the selection. The complete observer elapsed time was 82.569351518 seconds; the 1.093-second nextest summary is only the test-run interval and excludes its preparation and surrounding checks. The selected source-defined cases were:

- suite::skill_approval::shell_zsh_fork_still_enforces_workspace_write_sandbox
- suite::tools::shell_command_enforces_glob_deny_read_policy
- suite::tools::sandbox_denied_shell_command_returns_original_output

Both source inventory captures have SHA256 `52c82de3e2542678ad6ddc9c71345d8b1c86eb514632fbff08d3a3e972296d06`. This is an inventory digest, not a Git commit.

## Complete original bytes

`original-evidence.zip` is **2,247,393 bytes**, SHA256 `6d0d91411b9cc955564adb4a7b90315f7e38f280d062c1fbbf7b8f7d73866840`. Its 26 members preserve 25 original files and 4,330,549 logical bytes, including the original five-test ZIP, original failed full-gate report/streams/JUnit inside that ZIP, all three-test original observer/streams/receipts/JUnit, and source inventories.

The nested five-test ZIP remains exactly **1,350,850 bytes**, SHA256 `791b50f0eeccc11a8050602d586deb699536785ad27f8b9edd900393e424a08e`: 29 members, 27 original files and 6,862,151 logical bytes. Its original failed full-gate report has SHA256 `fc2790ac03bc1f30e0979e321db5ff6fc716dd9d6b3260f7acc4db612ed03076`.

The original three-test REPORT is 33,770 bytes, SHA256 `52e7b491ab1754e8074d06429fdf9085be2e5792ec0477f3aa745c4bb9666706`. Its original 911-byte JUnit is preserved exactly, SHA256 `9a2090b41c06e1738359c2ae198b0ee7ffa8f8cb3d50be86f71e96d637ff77e3`.

## Independent readback and retained observer failure

Desktop archive job `1a23d88fd3f-e37d-6742` verified original physical identities before and after capture, all members, complete CRC and SHA256; it performed no new native calls or model requests. The archive, manifest and report were copied through the existing SSH connection to an independent private Mac directory.

Mac reader v1, job `1a23d8dd609-e37d-6772`, failed on an incorrect assumption that the original five-test ZIP member modes equal each source file mode. All 27 original bytes matched; that original ZIP deliberately stores every regular member as read-only 0400. Its manifest separately retains the source modes. The original failing observer, exact stderr, terminal failure status and mode diagnosis remain in `observer/`.

Mac reader v2, job `1a23d8ffd74-e37d-678d`, performed only readback. It verified all outer bytes/modes/CRC, every nested original byte, the explicit read-only nested container modes, the retained original source-mode records, the original JUnit and all identity/scope fields. The complete report is **1,730 bytes**, SHA256 `f215fcc211fab64510620a271b9ea1eef4b01e8189dcc0e398046fb2e546464a`. The Mac reader does not claim independent observation of historical Linux inode identities; the original producer's stat evidence is retained.

This branch adds evidence only. It neither reruns tests nor changes source, existing failed reports, the maintenance branch, or PR #308. Git publication readback is recorded separately after all files are fetched from the exact evidence commit.
