# Native network ownership and wire component

This directory adds private HIA gateway and SSH wire components for `network_inspect`. The exact generated sources were compiled by the pinned development B3 compiler and executed through 139 native calls across 11 complete gateway scenarios. Every call agreed with the independent HIA machine on its return code, the entire output buffer and the entire workspace.

The public route remains unregistered. Installed configuration and remote SSH captures in this qualification are explicit fixtures. The remote network collector remains a Python dependency. This component does not qualify an installed runtime, a cold compiler, production activation, whole-runtime replacement or old-stack removal.

## Source and compiler identities

The retained Runtime baseline is `d9f443d67f24b74e30ed2d16e43dfd6e0893cd81`, tree `af51c112a240da2c710e0b5a53858c7997204bdd`. Every imported source is independently bound by Git blob and byte length in `retained-source-inputs.json`. The bounded network result component comes from the preceding network-result change and retains its verified source and image bytes.

| Component | Source SHA256 | Native image SHA256 |
| --- | --- | --- |
| Gateway | 874e63da302b503263392564678a8e1614f75b6f7c740531443e70b4c0a83fca | 5a7bf35ce3fcc72290a46009f865f18ed89b1fcc2fb59efbc43f6c30509a067f |
| Wire | 72583f2d540475cde0f7554537fd7714b341226e9da582d69e826fb5592e1945 | c4e3a88fac36cb799302adbc21586afb92ad0b1a1b7aaba7ca6e894ce6034799 |
| Bounded result | c8c5de5ef7c76c98f4ce8e54c6ca2fce2191a118b30c1ddb2deb87faae4a987e | c936c3ef04f02db63b323468e9b471e5e41ec287bc2ae82396d318ad85a3ec9f |

The development B3 compiler is 646696 bytes with SHA256 `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`. It follows an explicitly retained Python B0 development seed. Its identity cannot be substituted for the installed compiler profile or transferred to production qualification.

`author_chain.py` retains the original continuation, region allocation and growth behavior of `extract_gateway.hepta`; its inverse AST proof binds imported functions. `wire.pseudo` retains the fixed SSH argument, environment and bootstrap owners from `public_inode_wire.hepta`. Generated composition files retain the authoring-stage facts, including `native_executed: false`. Later execution evidence lives in the separate native receipts; those historical authoring records are not rewritten.

## Ownership and data flow

The gateway first invokes host-only typed parameters. It then performs installed configuration operation 4 for the exact configured host name and verifies the returned name byte for byte. Only after that succeeds may it issue operation 13 for the configured target and platform. A substituted alias is rejected before any SSH request.

The successful child sequence is `[0, 1, 1, 2, 3, 4, 3, 6]`: parameters, configured-name lookup, configured-target lookup, owned SSH capture, transport decode, native JSON Value, transport feedback, bounded result. Error diagnostics use the retained JSON diagnostic owner. The result owner receives the original one-MiB SDK envelope ceiling, and a bounded-result error is preserved as an error.

The wire emits the existing fixed SSH command frame and the exact 16-byte private network packet `NINRQ001` followed by a little-endian u64 platform kind: 1 for Linux or 2 for Darwin. It accepts no caller-selected executable, command text or remote payload. The bootstrap helper length in this development test is explicitly a fixture; no helper or SSH command is executed by the test.

## Native observations

`receipts/native-equivalence.json` is the exact 106880-byte report, SHA256 `7306818eb005c105c8c39a0f2ecc43ca1a9831465765ae1d4550eb8b9e3a8959`. It records 139 actual native calls and 11 completed gateway scenarios. The native observer loads the actual image through a sealed executable memfd, uses guard pages and a read-only source buffer, and verifies explicit initial buffer hashes.

The scenarios cover both configured platform kinds, typed errors, unknown host, target lookup error, bounded-result error propagation, substituted host name, invalid platform, cancellation, invalid remote JSON and nonzero remote exit. Each gateway also exercises continuation redelivery. The nonzero-exit result is checked against the original retained error text and raw wait-status encoding.

Additional controls cover fixed wire arguments and environment framing, embedded-NUL target refusal, malformed wire input, the original diagnostic workspace minimum, foreign gateway workspace ownership and a malformed capture with its exit code in the wrong field. Inputs and retained images are rechecked at the end.

The observer restores the complete prior native output and workspace before each continuation call. This is exact state restoration across separate native subprocesses; it does not claim persistent physical buffers across calls. Application input and workspace ceilings are sixteen MiB and the output ceiling is one MiB. The larger application workspace accommodates the original diagnostic owner's one-MiB arena plus its full input. The compiler observer's one-MiB profile is unchanged.

Valid final results are compared with the original Rust network-result oracle. Error-owner behavior is checked against retained original HIA owners, explicit original literals and the independent machine. This package does not claim a new original-Rust equivalence proof for every transport failure.

The authoritative job `1a2735533de-10ced-16f81` completed with exit 0, durable complete output and a confirmed terminal publication. `receipts/native-job.json` retains the exact launch, terminal status and textual logs. The original per-call source, request, initial buffers, full resulting buffers and native observer logs remain at:

`/home/qq/hia-runtime-network-8a2b/network-chain-v1/native-vm-qualification-v5`

## Reproduction and evidence retention

The generator accepts `--runtime` pointing at the retained HIA source root, `--hepta` pointing at the Hepta API source root, and a fresh `--output` directory. The recorded build request in `receipts/original-build-request.json` retains the actual Python orchestration and its fixed compiler, source and output paths. Its stdin payload consisted of the four originally authored files and the exact `retained-source-inputs.json` mapping; original source and script identities remain available in the receipts. The recorded command is evidence of that completed run, not a request to replay an existing durable job identity.

Eight actual modules were compiled: gateway, wire, parameters, bootstrap, transport, JSON Value, JSON diagnostic and bounded result. `receipts/native-build.json` binds all source, image and compiler identities and original compiler observation receipts.

For a new independent verification, use a fresh output directory and a build report that binds the actual new paths. Run:

```text
python3 -I -B qualify_chain.py --hepta HEPTA_SOURCE --build NEW_BUILD_RESULT_JSON --oracle ORIGINAL_RUST_ORACLE --output NEW_EMPTY_DIRECTORY
```

Keep `continuation_probe_v2.py` beside the qualifier. Both reject optimized Python before executing development checks. The generator also rejects optimized execution in its entry point. Reproduce the existing original Rust oracle through the parent network-result directory's builder; do not substitute a new result implementation as its own oracle.

Earlier diagnostic attempts remain recorded in `receipts/diagnostic-history.json`. Their failures identified test initialization or capture-schema mistakes. The HIA gateway and wire sources and images remained unchanged across the final diagnostic correction.

## Remaining collector boundary

The original `NETWORK_CODE` in `src/mcp/runtime/inspect.rs` still owns remote command execution, decoded text stripping, JSON parsing with string fallback, and Thunderbolt file collection. Linux uses fixed `ip`/`ss` commands; Darwin uses fixed `ifconfig`/`netstat`/`lsof` commands. The original ten-second per-command and twenty-five-second outer budgets must be preserved. This package does not replace those owners or advertise the route.

The next acceptance step is a native collector with the original output schema and error behavior, followed by an actual configured-host-to-result integration. Final source manifests and route declarations must be generated from that integrated tree, with independent installed and production gates. The current development receipts do not authorize removal of the original collector.
