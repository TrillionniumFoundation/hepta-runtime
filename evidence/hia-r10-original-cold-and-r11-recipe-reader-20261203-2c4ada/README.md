# Original R10 failures and the R11 source-recipe reader fix

This record preserves the original observations. R10 and R11 remain **HOLD as common installed products**. No native qualification, model request, adoption, rollback or recovery is supplied by these read-only checks.

## R10 outcomes

Runtime `45df75fcdf4d177998a1c45cc9e54dab5d3c6e35` selects Hepta F `a0d6c384250da3d19dccc235c46e303cb98a553d` and D `3230bf6f4a7068ccd57e0ad1a92f4e7230df44e9`. The tool catalog remains SHA-256 `bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26`.

The [original push job](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47152780889/job/144418497534) passed prebuild, all sixty cold phases, post-cold construction and formal release construction. Native cold work was 160.628806267 seconds, followed by 0.004245998 seconds of cleanup. The complete original 12,595,147-byte trace was independently parsed with the original strict observer: 50,312 descriptor execution calls, 50,307 executed processes and 50,307 terminal processes. It contains one successful original entry.

Both downstream consumers then refused `native post-cold installed tool inventory differs`, before language witnesses or MCP calls. The actual source recipe and retained tool manifest contain nine outputs, including `hia-release-set`; the consumer expected eight.

The separate [R10 PR common job](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47153060806/job/144419528967) hit the unchanged 180-second cold deadline. The [R10 PR installed job](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47153060965/job/144419529570) also stopped at default-distribution cold construction. Their native work times were 180.002080820 and 180.005784508 seconds; remaining owned processes were zero.

The unique physical ROG campaign `1a23ce97b85-e37d-6012` retained its original failure: toolchain passed, native cold work 180.003455709 seconds, cleanup 0.031318217 seconds, deadline hit and zero remaining processes. Its durable terminal exit was 1. Acceptance, installation and lifecycle are not promoted.

## R11 fix and its validation

[Runtime PR 356](https://github.com/TrillionniumFoundation/hepta-runtime/pull/356), commit `aa5f85ab73fe7600fec96846876a9ef5a5878b1f`, changes three files on top of R10. The shared consumer now obtains the exact publication set from the frozen source recipe and full source authority. It retains the eight mandatory consumer roles and requires the precise output set, stage count, sizes, digests and published modes. Output receipts cannot choose their own inventory.

The original refusal was reproduced against a non-executable nine-output fixture. The new reader passed 45 custody controls and all 6 original construction controls. Missing output, same-count substitution, stage-count drift, mode drift and source-recipe mutation remain refusals.

Fourteen complete original CI files were then independently read, CRC/SHA checked, transported without modifying their bytes or modes, and presented to both readers: actual B3, cold report, source/tool/build manifests and all nine products. R10 reproduced its exact refusal; R11 passed custody on those same original inputs. The 7,764-byte readback report has SHA-256 `61df52c0a1a7801bf339ab22766a065afc82c9d67b2a0965910d41a729e6aff3`.

This establishes the reader repair. Recipe layout parsing is not native execution proof: the unchanged execution-chain reader still separately requires the original entries, arguments, owner receipts and complete stage journals.

## Subsequent R11 native failures

These later results are stored separately from the frozen ZIP context, whose R11 CI state was still pending at capture.

| Original R11 job | Native cold work | Cleanup | Outcome |
| --- | ---: | ---: | --- |
| [Push common](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47166575337/job/144468197320) | 180.006521241 s | 0.032796103 s | Deadline hit, zero remaining |
| [PR common](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47166719352/job/144468710558) | 180.004844237 s | 0.023200574 s | Deadline hit, zero remaining |
| [PR installed](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/47166719096/job/144468712189) | 180.009806075 s | 0.030188526 s | Deadline hit, zero remaining |

Both common external observers stayed within their own deadlines and reaped their tracers. The installed toolchain passed in 108.354711968 seconds. Language, MCP, adoption and recovery remain unqualified on R11. The follow-up files retain the exact four original HIACOR01 byte streams in base64 and their independently decoded report; unsigned exit words are represented as exact strings.

## Complete retained archive

Two ordered parts reconstruct a 2,879,274-byte ZIP, SHA-256 `f64fad0d3e5926fc6c90110a4eb1838c9ef9e10187a3bf643b953e599fae6a89`. It contains 133 original files totaling 28,056,775 bytes, plus its exact manifest and context. It preserves the original selected R10 CI members, complete cold trace, actual post-cold products, ROG failures, source controls, source code, original-CI custody readback, and original download failure.

Run:

```sh
python3 verify_original_records.py
```

The verifier checks both Git blob identities, full part and archive SHA-256, the exact ZIP inventory and all CRCs, every original file byte count and SHA-256, and both metadata copies. It executes no native product.

Whole GitHub artifact ZIP hashes were not independently verified: bounded complete-member range reads were used. Duplicate HTTP windows and the incomplete whole-download prefix are omitted from this publication; the prefix remains on the original Mac with its full file identity recorded. The original 240-second download timeout remains preserved. A successful readback never changes an original failed native outcome.
