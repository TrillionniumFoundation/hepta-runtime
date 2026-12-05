# Runtime recovery component evidence — 2026-12-05

## Exact tested source

The source commit is `c25ed22966bf0bdc8290bd92c0d574cbb9a8e27d`, tree `55b02ed016edfc8682079bfc18732c08e3c45023`. Its ordered parents are #408 `95b4934332ac15667617079bd51f32d7bebf1b86`, #384 (including #380) `55ad305e243b6addca01004eff86ecc04874f3ff`, and #383 `c2100cf5f87e9842cb245e493ce15f1a06522321`.

The tested tree contains 5,306 files. Its complete source-manifest SHA256 is `46980f2ce0af57640fdc93b5b0379be98f5157892df848f81c87f5df38292b51`, identical before and after both feature runs. Every changed source file was read back in full through GitHub and compared byte for byte before this evidence branch was created. The source commit remains the tested tree; this separate evidence commit is not substituted for it.

## Actual result

Durable job `1a246cd115d-e37d-10547` on configured host `ai395` authoritatively succeeded, exit 0, without timeout. Both original selected groups passed: **110/110 with all features and 110/110 without default features**, one test thread, zero retries, no fail-fast. Wall time was 1,781.77 seconds. Rust 1.95.0 and cargo-nextest 0.9.137 were checked before use. The runner retained the original optimization/debug profiles, 1,800-second command windows and 3,600-second aggregate window.

- [Complete v4 result](component-v4-result.json): 4,301 bytes, SHA256 `a9d11d4b50067b535b940b3a30c3005aed85817414a02f66a87d108f32f29573`.
- [All-features original stderr](component-v4-all-features.stderr): 16,702 bytes, SHA256 `01a95f6573f868ab18d3cdee16a345acdece0e7c46aac42c3a5d3487ba03bd6b`.
- [No-default-features original stderr](component-v4-no-default.stderr): 17,882 bytes, SHA256 `d506060a5349891c9f9ccf63002cc4607d8e9d8568f3f05caadd36e5a8304e28`.

Both test stdout files were empty; their SHA256 is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. The exact argv, budgets, runner, terminal response and source export manifest are retained alongside the logs.

## Preserved failed predecessor

Job `1a246b427e6-e37d-1037b` compiled the original candidate in 18m49s and executed all 110 selected tests: **95 passed, 15 failed**. The 15 failures were REA fixture writes returning `EDQUOT`; the helper explicitly selected `/tmp` instead of its configured temporary filesystem. The no-default group was not executed in that failed attempt.

- [Complete original v3 result](component-v3-result.json): 4,375 bytes, SHA256 `e3a2692e3d5022a641b9ac90959c1a13792fc426ec6e4d5d4d7a9608cbd6a05f`.
- [Complete original failing stderr](component-v3-all-features.stderr): 33,918 bytes, SHA256 `7a4ca983a1c06706ed85d13d66274e6f7e9c61a866b41b060cdf14dc93cfe4df`.

That source tree was `6003605b7320a9c735bf486b6613ec645eae35ed`, source manifest `d5445b18f30174c2770e05044756f912aad44654934476263ded60dba3cb5903`. It remains failed. The fix lets tempfile exclusively create an owned child of the configured temporary root, checks the platform AF_UNIX pathname bound with a conservative socket child pathname, and retains the original `/tmp` fallback when that probe exceeds the limit. No fixture cases, assertions or limits were removed; shared `/tmp` was not cleaned or reconfigured. Only derived Cargo build artifacts were reused.

Earlier attempts also remain failures: v1 rejected the preinstalled nextest 0.9.151 before compilation; v2 used pinned nextest 0.9.137 but the C compiler hit `/tmp` quota while building ring, before any test ran. The v3 result retains its preceding attempt provenance. None is relabelled by v4.

## Qualification boundary

This is **component-only qualification of the exact source commit**, not a claim that the complete runtime suite or CI passed. Full CI, an installed package, the real eleven-tool MCP campaign, adoption/rollback/cold recovery on that same installation, and the native #404 integration remain unqualified by these records. The REA ledger was regenerated normally and retains 229 OPEN / 0 qualified tools. Frozen reference evidence was not requalified.

The separate native combination keeps native asynchronous ownership and is undergoing its own actual compilation and native terminal checks. Its source and results must not inherit this hosted component result.
