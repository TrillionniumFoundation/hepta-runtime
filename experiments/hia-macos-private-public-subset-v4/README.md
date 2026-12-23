# Native macOS private-prefix public MCP subset

This experiment binds the actual Apple ARM64 runtime build to a private-prefix MCP installation and observes two controller epochs against the same retained state. The source pair is Runtime `6f5b66fe63ad880f38fa66ff71e668d1c72bef9b` (tree `09d55b18b602f98695144233efe35b9dfcebd6ab`) and Core `b0a7ad3ff2c01f1f68e4b03461c470bca355343b` (tree `faeef7be357e82266abcccf92058d463ad46eb5e`).

The v4 admission reader accepts the completed seven-command build observation, including the exact expected no-argument root-helper refusal. It checks the actual Mach-O image, original build driver and all 19 retained captures. A wrong exit, argument, deadline, source identity, image identity, or incomplete build remains refused. `SOURCE_RELATION.json` records the two changed admission functions; the public protocol and cleanup keep their original implementation.

## Actual results

| Observation | Original execution | Result |
| --- | --- | --- |
| Native build and seven original command observations | `1a2a40cf311-d253-14c02` | PASS; locked Rust 1.95 build; native image 25,892,080 bytes |
| Build-admission and execution-policy reader controls | Original controls report and complete stderr below | 14 tests, zero skips; original 20-second child budget |
| Public MCP and retained-state observation | `1a2a41bfa07-d253-14d29` | 10 native checks within the original 240-second child budget |
| Original source and observer custody | Original owner report | Both complete source inventories and selected inputs physically unchanged; child cleanup confirmed |

The ten native checks cover the admitted image and source pair; protocol `2025-11-25` discovery of 114 tools; an actual permitted local read; refusal outside the configured root; the exact execution-policy refusal for a fully specified process request; actual retained `effective_config` and `host_list` results; replay with the same operation key; refusal of a changed operation under that key; and complete original result replay after a controller restart under the same prefix. The 1,604-byte configuration result and 566-byte host result were independently read in four and two pages. Both original controller processes exited zero and were reaped.

The native public report and original owner report qualify this finite private-prefix subset. Remote execution, SSH authentication, a system service, Linux manager support, the ARM HIA Native Read chain, whole-Worker delivery, full Runtime release, cross-boot recovery, ChatGPT-caller isolation, and replay of unfinished effects remain unqualified, as recorded explicitly in the original report. Other Rust CI and platform results retain their own owners and scopes.

## Source and evidence layout

The observer, admission tests, and source relation are the exact bytes used in the successful original checks. Small original build, controls, native, and owner records are published verbatim under `originals/`; their original host paths and timestamps remain intact. `MANIFEST.json` binds each published member to its full bytes and records the original location of verbatim members.

The complete source physical inventories, source-row maps, native image, retained RPC files, and build capture set remain at their original paths, pinned by these reports. This directory is not an independently portable replay bundle. The admission tests intentionally read those exact existing artifacts on the recorded Apple ARM64 host and do not dispatch Runtime.

The observer takes explicit source paths, binary, original build receipt and digest, private prefix, and a fresh evidence directory; its argument parser lists them. The original owner `DRIVER.py` retains the exact invocation and deadline. Reusing an existing output path is refused. A changed source pair, image, host, or installation needs its own admission and native observation.

No credential contents or private configuration are published. Controller argv retains only the original token-file path. Original failed or cancelled attempts elsewhere retain their original conclusions.
