# HTTP-only resume fixture candidate — qualification pending

This checkpoint adds a test-fixture candidate for the original Codex 0.144.1
`exec_resume_last_respects_cwd_filter_and_all_flag` timeout. It grants no CLI,
provider, maintenance-trial, or product-release qualification.

## Exact change

The original local WireMock fixture serves HTTP SSE. The candidate answers only
`GET /v1/responses` with `Upgrade: websocket` using HTTP 426, exercising the
client's existing HTTP fallback. The original POST response sequence is unchanged.
The target test records only method, path, upgrade header and elapsed time after
each of its five original CLI processes. It requires one upgrade and one original
SSE POST per process. It does not record bodies, authorization, or other headers.

All five CLI argument/cwd sequences, both 1,100 ms sleeps, rollout assertions,
the 60 second nextest limit, one configured retry, eight test threads, and the
1,800 second complete gate remain unchanged. Production WebSocket retry behavior,
provider selection, model selection and accounting are unchanged. The fixed P1
model remains gpt-6.1-sol/high; no paid model or token-count request has been sent.

Upstream: openai/codex commit 44918ea10c0f99151c6710411b4322c2f5c96bea,
tree 6c4d9c247f20ef879c8572eec76798edf9e96425.
Original resume.rs: 21,163 bytes,
SHA256 1f584864e1fb577d3b5bb433ef895b62092b74759eb06cd16f6798ed5f2c3316.
Candidate: 23,869 bytes,
SHA256 0d0a8365d3fe523bf85da903a2dc8fa08138fb2eafb03c32ef668e9db57cdc4e.
The inverse guard removes exactly these additions and recovers the complete
original file. Official `core/tests/suite/websocket_fallback.rs` at the same
commit already tests HTTP 426 fallback; its Git blob is
cdf77694c28dba5c96123f7497e0a2b708337b4a.

## Preserved preparation failures

1. Preparation v1 rejected a local snapshot commit identity before copying or
   testing. The existing checkout has local commit
   65ff1dc04ebdfba864f46cd9c520d48fc9359753 with exactly the official tree above.
   The independent identity report confirms this distinction; no official commit
   identity is fabricated.
2. Preparation v2 retained a 120 second `git clone --no-hardlinks` timeout with
   complete cleanup. Its partial destination is not reused.
3. Preparation v3 reconstructed every one of the 5,389 official tree members
   from verified bytes, preserved all registered prior overlays, reconstructed
   the exact official Git tree, and passed `git fsck --full --strict`.
   The full 5,403 member candidate differs from the prior snapshot only at
   resume.rs. The explicit official member copy/readback took 15.838665470 seconds.
   The preparation still ended HOLD before formatting or tests because its
   prior-ELF custody check incorrectly assumed that Cargo's executable had only
   one hard link. A separate read-only observation found the exact two paths for
   the CLI inode and one path for the old test inode. A separate follow-up will
   retain the actual bytes with complete link-group and before/after identity
   checks; neither this original HOLD nor the old binaries are rewritten.

The prior complete 402-test gate remains HOLD (401 passed, one 60 second timeout)
in the sibling codex_resume_local_git_fixture_v1 evidence. The isolated local Git
fixture remains required, with no global account changes. The next executions
are an exact 60 second target test with real HTTP request metadata, followed only
on success by one complete original 402-test gate. At this checkpoint no test has
yet run with this HTTP fixture.
