# B04 local execution evidence: Runtime 26cc5c6 / Hepta 7486880

This records **development/local** actual stdio MCP and pre-existing localhost SSH observations. It is separate from PR #452's original exact/prospective full CI and GitHub-hosted common/audited integration gates. No source, production profile, SSH key or SSH configuration was changed for this local run.

The public Runtime commit 26cc5c6bd983fe8ddcf3f8711393aa16fe6a0e98 and compiled local commit 43edb0d97556eef5c0596a4d5a7269101ad6f85c share tree 4737c98962f9c438a36a392256dca39df3825a44. Hepta is fixed to 7486880f39d0b422bf724475ac9d61ed9ebdc82b, tree 6f45fc642d03dc3500229b86b32540424cc42929. The selected execution backend identity is 8c953e76e7d05e5d2b0778bd10300d1905178c1f9f156edc0b57917c37dbf76e; the default hosted identity a615 is a different profile.

## Original history stays intact

- **local-v1 HOLD:** the external handoff supplied the default hosted backend pin. The explicit execution selection correctly failed that comparison before controller/HIA worker state creation.
- **local-v2 HOLD:** the real positive pair and adoption/replay completed. Its driver expected a same-key/body conflict as a tools/call isError result; the intended refusal actually used JSON-RPC HIA_OWNER_UNAVAILABLE.
- **local-v2-continuation PASS:** it verified the original protocol, source hashes, successful owner and context, then continued the same adopted slot. It did not repeat the preceding positive pair or adoption.

## Observed execution

Seven distinct fresh native execution children covered 1,027 measured calls and 4,108 full-RAX probes, retaining 35 original fresh-proof SMT query instances (five distinct query byte files). The positive and strict-cost pairs each evaluated all 256 u8 inputs per side. Held leases retained the candidate across rollback; new leases used the baseline; released leases were refused. Each future invocation repeated fresh proof and exact sealed/live executable-byte checks.

The explicit net-benefit requirement refused adoption with E_HIA_COST_INCOMPLETE after a real accepted evaluation because all external costs remained null. A wrong compiler pin kept its original UNKNOWN response and failed job across retries and restart. Final isolated owner inventory contained 90 succeeded jobs and the single intentional wrong-pin failure, all with confirmed terminal publication.

The qualification.json file binds the source identities, native counts, original owner chain and all three raw report hashes. The raw-evidence-manifest.json file identifies the unmodified full original remote reports and transcripts. Run/lease witnesses and all original SMT bytes are retained here. Earlier 53-per-feature selector controls refer to identical Rust/catalog/build Git objects; they do not qualify the new whole tree or replace full CI.

The scope is the explicitly selected finite pure-u8 scalar shared profile. It does not establish a wholly self-hosted Core, a wholly native worker, absolute safety, general Rust/C++ performance superiority, or net optimization benefit.
