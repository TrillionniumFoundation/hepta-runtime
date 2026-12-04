# Stage 8: explicit workspaces in the remaining original test fixtures

This is a derived developer-test source checkpoint on OpenAI Codex commit `44918ea10c0f99151c6710411b4322c2f5c96bea`. The complete upstream tree is `6c4d9c247f20ef879c8572eec76798edf9e96425`; the private import commit remains `65ff1dc04ebdfba864f46cd9c520d48fc9359753`. The normal full-source verifier checks all 5,389 original and 5,412 candidate files, including the exact 61 changed paths and 23 new files. It neither resets Git metadata nor treats the private checkout's HEAD as the patched source.

The source59 full five-project gate executed all 3,426 runnable tests: 3,421 passed and five failed. Those originals remain unchanged. One failure used an explicit cwd with workspace roots left at the fixture's former temporary directory; its adjacent symlink fixture had the same setup defect. Four remote-compaction parity cases compared otherwise equivalent requests whose workspace roots still named independent temporary directories.

The two reviewed fixture patches synchronize the explicit cwd and workspace roots during fixture setup. The hardlink and adjacent symlink tests also assert their root and outside-directory relationship. All original content/inode, outside-write refusal, normalized request comparison, and tool assertions remain. Production sandbox logic, request normalizers, budgets, and provider selection are unchanged by these two repairs.

## Actual source and test results

- Normal source application and the original formatter passed; complete candidate manifest: `ad45591b8ec7b7171bb24b71c5e9e7ad11b0cd8ded113fa6b0c195d29ca2dd70`.
- Complete normal forward/reverse patch and source binding passed in H job `1a23dfafc2a-e37d-6a6e`; original report SHA256 `a5fe861ad1f66aec4b373f95f0ccc5df21af8e33021041677b126cd40485d02a`.
- Both complete original fixture families passed all 45 cases in H job `1a23dfdff03-e37d-6a7f`. Original report: 107,485 bytes, SHA256 `a548a8c781eda46c864c8dd036a52eed0164dce7acae3931bf8cb32e6d3cee73`. JUnit: SHA256 `6d3c160aaa026d904d3a390f0f2052b6d98d07a8d612c11652960bfa960582c2`. Owned execution was 85.648413399 s and cleanup 0.002071874 s.
- A fresh native enumeration on this exact source passed in H job `1a23e009b45-e37d-6a89`. Its complete 526,318-byte list is byte-identical to the previously published list (Git blob `d2eb4c513e76e8137cfadbfebd5182123c889f19`, SHA256 `85558f77ef33e309b6eacc95f8197071248ff7fbc2e9a59755a0574b8bd8e537`). It contains 3,426 runnable and the exact 15 original explicitly ignored identities; listing is not test qualification.
- The original full five-project command is running in H job `1a23e01dd91-e37d-6a8e` at publication. Its result is pending. The driver accepts only the complete exact runnable identity set and the original 15 ignored identities; there is no new test filter. Source59's separate seven-case and Linux-123 reports are recorded as historical, not current-source qualification.

The developer observer retains 1,800 s work plus 3 s cleanup, eight test threads, and the original 60 s per-test deadline with one retry. The explicitly versioned developer resource profile enforces actual 16 GiB cgroup memory and zero swap while preserving inherited address-space limits; the earlier 16 GiB address-space failures remain failures. This does not alter the frozen maintenance experiment.

Full workspace and real derived-CLI inspection remain pending. There have been zero generation requests and zero input-count requests. No P1 provider, strict inflight-token authority, or real maintenance/NDU comparison qualification is granted by these tests.

The source59 originals were independently archived and fully read back (317 regular files, 49,558,147 logical bytes). The 9,471,881-byte archive SHA256 is `bad798e14cf6424d97e2cf47fb60f652059b231c86c15902eb7dc7050f94dd9e`; its Git part publication is pending separately. The failed first Mac network upload is retained and does not affect any test result.
