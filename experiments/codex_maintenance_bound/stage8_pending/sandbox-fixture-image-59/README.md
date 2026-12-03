# Stage8: complete 59-path source checkpoint, tests pending

This checkpoint binds the three independently reviewed repairs to one complete derived Codex source. It does not grant full-project, CLI, provider, budget, or real-maintenance qualification. Real generation requests and input-count requests remain zero.

The upstream authority remains `openai/codex@44918ea10c0f99151c6710411b4322c2f5c96bea`, tree `6c4d9c247f20ef879c8572eec76798edf9e96425`. The private import commit remains `65ff1dc04ebdfba864f46cd9c520d48fc9359753`. All 5,389 upstream and 5,412 registered candidate files were actually read. There are 59 changed paths, including the same 23 new files. Private Git HEAD, index and config are unchanged.

## Repairs

1. The core test builder supplies its actual temporary workspace cwd to the normal ConfigBuilder before workspace roots are resolved. The skill test now also proves its denied-write target is outside the resolved workspace roots. All original approval, output and file-existence assertions remain. Original syscall evidence showed the previous fixture had authorized the source/core directory where it also created that target; the previous write was permitted by that incorrectly initialized fixture.
2. Linux bwrap materializes an exact literal deny represented by GlobPattern instead of discarding it for containing no wildcard. Actual wildcard depth and match limits, canonical targets, downstream writable-symlink rejection and missing-path guards remain. Five added unit cases cover exact versus nested names, zero scan depth, missing paths, canonical targets and the original match limit. The original unified-exec integration failure genuinely printed its fixed denied-read test secret; it was not merely a parser default.
3. The image test fixture uses Fast+Sub PNG encoding for its same five flat RGBA images. Production resizing/encoding, dimensions, pixel values, original assertions and the 60-second test timeout are unchanged. An earlier independent component compared every decoded pixel; the original whole image test is still being rerun on this source.

## Actual preparation evidence

Normal patch application and the original `just fmt` completed in durable job `1a23ddb47a0-e37d-697d`. Only bwrap.rs was adjusted by the formatter. The application report is 35,378 bytes, SHA-256 `08cd0974144c5efc7f1daf49ee5080b3f32e4b4161753053e5390469ffd7ea6a`.

Full normal source binding completed in durable job `1a23dde588b-e37d-698f`. Forward index and reverse worktree patch checks and the original full-source verifier all passed. The complete source manifest is `b87151dce8db1b1243c640c3b695ab3b7e4135d46f4e32e038905332c69d3a84`; the report is 18,318 bytes, SHA-256 `409f37dbf7ec8cf68668eb7fd9f6c992e9b0eb760eac42ebc9cd3a765b2b5f46`. The verifier's only change from the preceding verified version is its exact registered path set.

The cumulative patch is 285,038 bytes, SHA-256 `3ef4011cf9230ca5c7b4ae1d7c8c4a53b79b369f1cf3bce886e22e0ece486371`, Git blob `6882d5928c9def01fff181a52d48fb2977485dab`. It was completely read back in five version-bound chunks before Git publication.

## Pending gates and unchanged authorities

The six original approval/denied-read cases plus the original image-budget test were submitted exactly once in `1a23ddf09a9-e37d-699a`, without ptrace. No result is claimed in this checkpoint. The separate Linux sandbox suite, full five-project gate, workspace gate and real CLI inspection still require results on this source.

The explicit trusted-development observer uses actual cgroup MemoryMax=16 GiB and MemorySwapMax=0, with inherited RLIMIT_AS recorded unchanged. It retains the earlier failed 16-GiB virtual-address-space profile. Original 1800-second work, 3-second cleanup, 60-second nextest defaults, one retry, eight threads, original public offline Git fixture and complete source/formatter-auxiliary readback remain. No production sandbox, frozen maintenance adapter, task, model, token budget or credential configuration changes are authorized by these preparation results.

All earlier 53/55-path failures and traced diagnostics remain separate historical evidence. No successful component or later retry overwrites them.
