# Direct HIA MCP across two machines on 2026-12-28

The default development scene passed on a macOS arm64 controller and a
separate Linux x86-64 Worker using an existing SSH route. The controller
exposed all twelve HIA tools through Rust stdio MCP. Its restarted process
replayed all 42 original calls. The 42 unique request digests still belonged
to the same 42 Workers. No additional Worker appeared on replay.

## Inputs and boundaries

Both clean Hepta checkouts were at
`d458514b6da89bdd1bdbee4576d32af46f5fbaae`. The initial test scripts came
from Runtime `bc6572374c15a03b74db9739d8ca540a99f3cb05`. The controller used
an existing executable. Its digest identifies the actual bytes, with no build
attestation linking it to that Runtime commit. The table includes the specific
gate versions used in this observation. Subsequent source checks are separate.

| Input | SHA-256 |
| --- | --- |
| Rust controller executable | `89903a8872c3fdd3b7b50c547a2785690168cc26dd3a332beb3052d07e895a68` |
| Catalog | `e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9` |
| Worker | `217ea4560123b71e1605e0bbafcc917b645478821acfcd5a8807d06c52531fc3` |
| Default backend | `d9893c53210a4530a9610828b8793ce8aa29638a6f9d29c4e0ff4fd2c07e8437` |
| Initial lifecycle gate | `8d9cf3f663dd46e29135a7af14b5efda8d4bce682c07d8c4e26b51dcec4156f3` |
| Default gate at completion | `d64bde746d3c4df21facc9534bfe72e775056a9458c047e1c14e2adff900ab56` |
| Failure recovery gate at completion | `44037216fd695e0a0fe9e8a3d4e42aa985244a1624e0e4327be5fec02f97ebbe` |

Follow [the cross-host instructions](HIA_CROSS_HOST_LIFECYCLE.md) using
separate private roots for each control. Check the source pair first with
`scripts/check_hia_source_pair.py --hepta-root HEPTA_ROOT --observe-default-worker`.
For a new experiment use a new campaign. To observe an interrupted operation
retain the exact existing campaign, configuration, inputs and controller state.
The recorded reports contain machine identities, paths, native request keys
and full protocol transcripts. Only digests and aggregate results appear here.

## Default assembly scene

The client ran Hepta's `scripted_loop` with `hia-asm.v2`. It provided a
baseline containing 128 redundant additions and a simplified candidate.
The objective was shared ELF file size. The files were 17,816 and 13,720
bytes, a saving of 4,096 bytes (22.99%). All 256 planned byte inputs ran.
Core admission, Core equivalence and encoding checks returned `proved`.
The evaluation explicitly reported
`universal_equivalence_or_native_refinement_proved=false`. These observations
provide no timing comparison or general safety guarantee.

| Tool | Calls | Tool | Calls |
| --- | ---: | --- | ---: |
| `hia_describe` | 1 | `hia_read` | 18 |
| `hia_artifact` | 8 | `hia_context` | 2 |
| `hia_candidate` | 2 | `hia_inspect` | 1 |
| `hia_verify` | 3 | `hia_emit` | 2 |
| `hia_evaluate` | 1 | `hia_adopt` | 2 |
| `hia_rollback` | 1 | `hia_slot_status` | 1 |

There were 41 completed responses and one expected rejection. Adoption
advanced generation/epoch from 0/0 to 1/1. A stale 0/0 adoption received
`E_HIA_GENERATION_STALE`. Rollback restored the baseline at 0/2.
An independent keyed `hia_slot_status` returned the same 0/2 and baseline
digest. The controller and Worker agreed on all 42 canonical JSON responses.
The retained direct stdio rejection had equal JSON text and structured
content with no extra `error_code`. The separate
[eleven-tool client observation](HIA_AGENT_U8_OBSERVATION.md) saw a smaller
tool surface and an extra structured field. These differences were absent
on this direct route. The observations do not identify which intermediary
changed the other client's interface.

The first three attempts retained `INCOMPLETE` reports. The controller first
observed a publication change on call 12, then lost a log page on call 30,
then disconnected during a status read before observing that original call.
The gate checked the retained histories of 12, 30 and 30 requests and resumed
the same campaign. It reobserved the original Workers on page failures at
calls 30, 38 and 39. One connection close required an identical owner read.
Both final controller sessions exited normally. Before and after restart,
the gate compared all original durable owners, confirmed terminals and
complete streams. The distinct original logs totaled 1,151,168 stdout bytes
and zero stderr bytes.

## Failure controls

The in-flight control interrupted only the test controller while an accepted
Worker waited on its private journal. Restart retained that live Worker and
the completed artifact. The wrong-pin control observed the original failed
Worker with exit 2. Both controls passed independently.

In the timeout and cancellation controls, an SSH disconnection interrupted
the final status read after the original terminal and restart had been
recorded. Both initial reports remain `INCOMPLETE`. Each recovery used two
new controller sessions to observe the one original Worker. Both retained
the original timeout budget (4 or 120 seconds), complete terminal and logs,
and `HIA_WORKER_TERMINATED` with `status=unknown`. The recoveries started no
Worker and issued no cancellation. Passing the observation checks preserves
the original failure.

## M3 native JSON and Core

The same controller used a second existing SSH route to the Linux x86-64
machine that built the M3 installation at the same Hepta revision.
The Worker freshly reported all four expected installation digests. The gate
used the original manifest in place and a fresh private state directory.
To reproduce, select `--mode m3-json-core` with the
[explicit M3 JSON/Core profile](HIA_M3_GENERATIONAL_MCP.md). Establish
the pins from the actual installation before using this configuration.

The word-memory scene used seven tools in 16 completed calls. It validated
the v9 input, produced a 7,496-byte ELF object and checked a fresh native
rederivation. Both receipts bound the same M3, native Core and private JSON
identities and recorded successful `sealed-memfd-exec` compiler invocations.
The bytes and object identity matched. The output object was never executed.
This profile provides no evaluation, adoption, rollback or slot authority.

The original controller exited normally after a broken SSH connection
interrupted a status read during owner verification. Its `INCOMPLETE`
report and completed scene remain intact. A separate `--resume-after-scene`
run passed with 16 distinct original Workers, 16 exact restart replays,
205,525 bytes of original stdout and empty stderr. Both recovery controllers
exited normally. The checker independently recomputed the full native process
digests for all 16 M3 calls, all 42 default calls, the three default recovery
prefixes and the original timeout and cancellation requests.

| M3 evidence | SHA-256 |
| --- | --- |
| Outer manifest | `73a45d6abe5c7ea3264bba214fed1503c8bdcdd5f0113eff667bb86af83872c0` |
| Backend | `287823ad3326234e641e25047112c6165af22209ae3a53b6ea01c1fa8e5792fb` |
| Internal helper | `2ff08919415dbdaf6fd118b679bd117579f05d6b6029af11254f163df7405307` |
| Original gate | `c2ac5e6fc335c7dd20fe12223b4ebe439f9640a6c3eb7cf7eba31019c4060aa6` |
| Recovery gate | `426c89caf3647aba81b29c69037f72e00b692e1c3543ee1a259b5baa4e856695` |
| Original report | `994501f743a1728ed42f0a17e7e79ad5047e06d178649fbd68174326343800f2` |
| Recovery report | `5905fda3a992483f82ee44ec281ee1a82547a3115e05f0ef0de6c5633f9c8d87` |
| Recovery journal | `db4225ded5f4df9113c57eedc08af9b64920268913d519b67a6bdc467afc3ecb` |
| Admission receipt | `d133ea6f753defdeddc81ae7d557c02e30b20a293a963aaab89eb30cfa7e227f` |
| Build receipt | `9ca6bb6d1635b795ba23c110bc25a18aa6eb79de03682fb7a2c02a8fa2527684` |
| Encoding receipt | `4a09f33e9013cf3588ec973f84304b1bf9a08f668db1cceace47e0746e758843` |
| Word-memory ELF object | `6af2c2c76e9db504a7545068e84e25592cd984ecfae55b0e587cd79c00503b99` |

## Retained digests

| Evidence | SHA-256 |
| --- | --- |
| Default report | `cacca4556f60b673309ed0b950349ae0657507c9fa5bdf9ce505d026855d0561` |
| Default journal | `45a5598f0c410a43f8d9eb71e12746ff2731afcc7f10c1180bc10a3101d18b7d` |
| Baseline ELF | `c1a53a5700f018193a3d6c59bdb6c179c310c8c38b7c54a10a51ca0ad51bc68d` |
| Candidate ELF | `30e86346cc263e58da246d5f46a1f036cb570a9d98a01bf1221ac34f02078727` |
| Evaluation receipt | `06b71358997a87fffcd749cc3faa052031af40e6ec530e599572f65b3fdd2de7` |
| Measurements | `89b476dd6955924d310c4b5d6e82ab9cda87d1fa4a17aaa5ce4971164b8ad912` |
| Adoption receipt | `00ea56c722cda6931313b4f84903008b28748432879b149d2c2e056790174339` |
| Rollback receipt | `90bd09ca8448f66e6e44107c49233c58d10f36debfe24a9ce44bbaba1cab036d` |
| In-flight report | `992a61df5710b0694a983b2c6a9265d8641018d6654fa324bb2656cf7640271d` |
| Wrong-pin report | `640da26e309b946b377b4c35f4e2b3d0b35ecb8ee3488f36586bb98f207d224d` |
| Timeout recovery report | `f791c2f786b3182d66bd53e537e99e0a209fd8f6abfe5206ad90b1928de35bf3` |
| Cancellation recovery report | `38aa305aa30227d67f2e6ef16b86e36c3ecc8d30848680026bad17084270b9b5` |

These tests retained Python-hosted boundaries and the fixed Worker route.
They did not change production services, select a native Worker release,
consume an installed-release lease, or establish mobile execution.
