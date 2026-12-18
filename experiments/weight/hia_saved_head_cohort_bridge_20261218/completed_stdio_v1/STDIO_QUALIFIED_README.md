# Saved-head cohort bridge: real MCP qualification passed

The opt-in research method `weight_cohort_saved_head_trial` now has one completed real stdio MCP qualification against the fixed BP4 and direct-edit D checkpoints. It connects the existing cohort owner and inverse patch backend to the previously qualified HIA head and first-legal argmax kernels. The ordinary production HIA v9 contract and production incumbent were not changed.

## Observed result

The single approved session completed all ten declared tool calls, then exited gracefully with process status zero. Its result is `STDIO_RESULT.json`, SHA256 `f606461ff7c5c964e9880f47389d889dd0a4f7e44eb4d71896b1bd55ee01843c`. Wall time was 11.116197 seconds. Kernel cgroup CPU increased by 5,862,987 microseconds and `memory.peak` was 471,363,584 bytes. The CPU 90-second limit was per process; the service's 100% CPU quota and 240-second wall limit plus five-second termination grace bounded aggregate service work. The final systemd summary's memory line is not used as the peak measurement.

| Work | Actual count |
|---|---:|
| Real MCP sessions | 1 |
| Declared tool calls | 10 |
| HIA saved-head calls | 1 |
| HIA first-legal argmax calls | 1 |
| Actual new native rows | 323 |
| Stable rows reusing the exact certificate | 71,110 |
| HIA F32 patch calls: anchor, forward, inverse | 3 |
| Logical parser invocations inferred from completed branches | 9 |
| New Actor, value DP, optimizer, integer dot oracle, compilation | 0 |

The complete 71,433-action policy has SHA256 `551831eb2d9d41cc8b0fbc4ee5cb0ffc98b48ce2457d4ccbf922cbe259cc98d7`, equal to the previously saved D Actor policy. This combines stability certificates with 323 genuinely executed native rows. It is not a claim that all 71,433 rows were newly executed natively, or that the complete original Actor is bitwise equivalent.

## What was exercised

The original owner first created a byte-identical BP4 anchor, then applied the fixed 147-record edit to reconstruct the exact D checkpoint. Wrong operator profile, candidate generation, and caller-selected kernel requests were rejected. A successful trial used one head/argmax pair. Reusing that request returned the same saved outcome, while changing its contents was refused. A separate zero-head-budget request restored the entire 17,592-byte parent checkpoint through the original inverse backend; replay returned the same refusal and restoration receipt without another inverse or head call. All immutable parent, candidate, and restored artifacts remained equal to their full expected bytes.

The successful prepared record was 265,612 bytes and the complete policy record was 143,694 bytes, both below the existing 512 KiB journal cap. The zero-budget prepared record had the same 265,612-byte content identity. Parser counts are audited control-flow inferences, not an OS process trace. Interrupted-started recovery was statically reviewed but no crash injection was performed.

## Evidence and limits

`completed_build_v1` retains the preceding one main build and one filtered test build, including five passing exact arithmetic/tie tests. The tested 674-file project manifest is unchanged. The qualified MCP binary is 93,374,400 bytes with SHA256 `ac8165cb5bda042f02f8cd07d4228c42fa50628e0e7563a38622e0bf9bc14042`; its remote single-link copies remain preserved. Source delivery had one known metadata-only TypeError before any source copy. The original empty claim and failed terminal output were retained; a separately recorded create-only continuation delivered the same six pinned files. This did not start an extra MCP session or native kernel.

The private Library archive contains all 100 original result, transcript, checkpoint, journal, source, and kernel files, plus its manifest: 101 members, 685,429 compressed bytes, SHA256 `540a255511844f38cbf47ac842887b49748c7fefc67f20d3086ae5d0afcdfe55`. All twelve JSON-RPC transcripts, ten tool-call records, and their raw parameter words remain private. Public files contain original non-weight results, the call summary, and hashes. The 93 MB executable is explicitly omitted from that ZIP and remains remotely preserved with its complete identity; project source and build evidence are retained separately.

This is a research implementation qualification. D's original planning gate remains false, quality admission remains false, and no production pointer changed. The feature still consumes previously saved H rather than providing a complete native body/tanh forward. Its exact sufficient stability screen currently uses Rust BigInt. Moving that screen to bounded HIA integer limbs is the next isolated native implementation gap, subject to a separate source and execution protocol.
