# Stage8: two reviewed fixes and explicit development resource profile

This is an experimental derived Codex source checkpoint. It does not qualify a real model comparison, the P0 product installation, or the frozen maintenance experiment. No model generation or input-count request has been sent.

## Source authority

The upstream source remains OpenAI Codex `44918ea10c0f99151c6710411b4322c2f5c96bea`, tree `6c4d9c247f20ef879c8572eec76798edf9e96425` (5,389 original members). The complete candidate contains 5,412 registered members, 55 changed paths, and 23 new files. The complete source manifest is `842ea71e175baf46fef7c6e4d5b5d014856397fe186e912d461eb542100c5a0a`.

The 272,192-byte cumulative patch has SHA256 `20ade1c5b0f6efb1348d8bbf023bc19a99d6d1918c9ebc0c766a7e6b6074a108` and Git blob `34c31edcc0de6a83c284b4ee89443d2b2771043a`. Normal Git forward index and reverse worktree checks passed. The complete original verifier checked every original and registered member. No upstream reference, index, or source byte was altered during that verification. The verifier changes only its explicit registered path set from 53 to 55; all other source checks remain intact.

## Reviewed changes

The skill-approval test's first event reader has already consumed `TurnComplete` when it returns `None`. Its second terminal wait was therefore removed. The no-approval assertion, sandbox denial/output checks, and outside-write assertion remain.

The unified-exec Zsh-fork approval provider now receives the same existing `sandbox_permissions_preserving_denied_reads` normalization already used for launching execution and by the neighboring shell path. This preserves denied reads while aligning the provider's two permission fields with actual execution. It does not change sandbox policy, denied paths, parent approval, explicit prompt rules, or general permission settings.

The original 77 ordinary failures plus 2 timeouts remain retained. Earlier causal controls on the unchanged source showed five Git/config tests pass with a private temporary directory and three sandbox-output tests pass with C locale. These controls do not replace the full project gate.

## Development observer qualification

The independent development observer is frozen at Runtime `f7c04438094e0b20b020247f3900e20fe4f3a62d`. It has an explicitly different resource profile from the failed 16-GiB address-space gate: actual cgroup memory.max is 17,179,869,184 bytes and memory.swap.max is zero; inherited RLIMIT_AS is recorded unchanged. The old address-space gate remains FAIL. This is trusted development-test accounting, not a new untrusted-candidate confinement claim. The frozen maintenance runner, per-cell clock, model identity, token budget, and provider admission are unchanged.

On the unchanged 53-path source, the original V8 fallback case and both original process-cleanup cases passed once. The exact report is 54,003 bytes, SHA256 `cf7a80cc7cbb723f1ef28f3ada5ad5bc96bfbd295fe42f16169dfc2c5cdde0f9`; H job `1a23da14084-e37d-681a` completed successfully. Nextest ran 3 tests in 0.673 seconds; the owned call took 6.070870718 seconds and cleanup 0.002511070 seconds. Actual memory peak was 484,352,000 bytes, all OOM counters were zero, and no process remained. Two already-exited adopted children were reaped through their owned pidfds without sending a signal. The primary child retained WNOWAIT ownership until final cleanup. Original source and all 86 formatter auxiliaries matched before and after.

## Pending gates and retained limits

The six targeted original approval cases completed with 4 PASS and 2 FAIL under job `1a23db12cfa-e37d-6869`. Both original denied-read unit cases and the parent-approval override / explicit-prompt integration cases passed. Both attempts of the skill script case reached the actual output assertion and failed: the captured function output says `Exit code: 0` and `allowed`. The subsequent separate filesystem-existence assertion was not reached. Both attempts of the parent-approval denied-read case reached an assertion that compares `result.exit_code.unwrap_or(0)` to zero. The JUnit's zero does not establish an actual child exit code: a missing parse result also becomes zero. The complete raw function result and optional exit code still require inspection; no forbidden read is established by this assertion alone. These failures are retained in the complete 7,766-byte JUnit (SHA256 `6c00564caf4741da66609c6eadc88466c829507a49d725f584df48b6977661d3`) and complete stdout/stderr. The source is not qualified; the deeper execution paths require repair. No assertion is weakened.

The complete gate report is 74,627 bytes, SHA256 `6bbd17216a00b15843f19ed603f922c053b47afbc3e92656e8956924f7ea5740`. Source manifest `842ea71e…` and all 86 formatter auxiliaries matched before and after. The original `just fmt` preparation passed in 14.790026585 seconds with unchanged source; the separately budgeted test call took 182.495691341 seconds, with 0.002432364 seconds cleanup and no remaining processes. Nextest took 22.905 seconds. Actual cgroup memory.peak reached the 16-GiB cap; memory.events.max increased by 409, with no OOM or OOM kill. These observations are recorded without attributing the assertion failures to resource pressure. The test still used the original 1,800-second work / 3-second cleanup and nextest 60-second / one-retry limits.

The Desktop SSH route was briefly unavailable. Read-only reconciliation through the existing strict SSH alias recovered the same original report; no test was restarted. The runtime's subsequent authoritative terminal record confirms failed/exit 1, complete durable output, and no timeout. The source-application receipt and the earlier development-profile parser HOLD are also preserved.

Full five-project tests, workspace tests, complete real CLI inspection, and actual provider budget admission remain pending. The frozen P1 selection stays gpt-6.1-sol/high, 8 tasks, 16 cells, 125,000 total tokens per cell, 4 feedback rounds, and at most 2,000,000 across cells. Existing ignored upstream live-provider tests must not be enabled as a shortcut. Any permitted skipped inventory needs exact original source and no-test enumeration binding.
