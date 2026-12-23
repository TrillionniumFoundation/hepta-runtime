# Native macOS private installation and public request recovery

This package binds the native ARM64 Runtime executable to its complete source pair, installs it into a new private prefix, and exercises public HTTP MCP discovery, reading, policy refusal, and retained request recovery across two controller processes. The current observer performs one invocation with a 240-second budget and retains the original request, response, and transport bytes for every RPC.

## Qualified source and executable

| Input | Identity |
| --- | --- |
| Core | `b0a7ad3ff2c01f1f68e4b03461c470bca355343b` |
| Runtime | `7e6e30cd30f3b4b83286835e0a72ccb79e262d53` |
| Native executable | 25,892,080 bytes; SHA256 `621238de2e2dafd64460439c2c938ba25845c9094bf881a717cbfa36ca69a081` |
| Source inventories | 4,765 Core files and 11,652 Runtime files |
| Actual controller platform | Darwin ARM64 |

The build reader admits the original successful `cargo build --locked --release --bins --all-features` command and successful Runtime CLI command from a build wrapper whose final jobctl-help probe failed. The jobctl command correctly requires its exact privileged interface; its ordinary `--help` refusal remains a failure in that original wrapper. The reader checks the five original commands, budgets, complete captures, binary identity, and unchanged source snapshots before allowing the separate private-public qualification. It preserves the original wrapper's `FAIL` status.

## Actual native behavior

The current execution completed ten checks, discovered 114 tools, and negotiated protocol `2025-11-25`. It read the original Unicode fixture, refused a path outside the configured workspace, and refused a fully specified process request at the disabled execution policy.

Two asynchronous requests, `effective_config` and `host_list`, produced retained results of 1,604 and 566 bytes. Each was reconstructed completely three times: after the original dispatch, by the same controller, and after replacing the controller in the same private installation. All six reconstructions preserved their original request IDs and exact result bytes. Reused calls created no new bindings; changing the operation under an existing key was refused. Both original controller processes exited with code zero and were reaped. Complete physical source identities matched before and after the execution.

`verification/PUBLIC_NATIVE_SEMANTIC_REVIEW_R3.json` binds all 37 original RPC records, the 18 result pages, both original requests, and the six full reconstructions. Those RPC originals are included under `verification/policy-and-recovery-r3/`. The complete archive index retains all 143 original members, including full physical source snapshots, on the Mac and in the workspace artifact cache.

## Two observer corrections

The first observer's process negative omitted the mandatory idempotency key. Its original response therefore established parameter refusal only. The current observer supplies the complete request and requires the exact host-specific execution-policy error; unrelated parameter, audit, JSON-RPC, or transport failures cannot satisfy that check. The previous native report remains unchanged. The current reader controls include four regression cases for this distinction, alongside the ten unchanged build-reader controls. All 14 passed under the original 20-second budget with zero skips and a clean child-process namespace.

The outer owner now assigns its qualification field after all cleanup and source checks. Eight retained final-scope controls cover late failure, missing cleanup facts, source changes, and the successful original case. The finalizer function in the executed R3 owner has exactly the same AST as that tested implementation. The R3 native execution also completed all of these final checks.

## Reproduction and scope

`source/qualify_macos_private_public_subset.py` accepts explicit Core and Runtime source paths, complete source rows and hashes, commit and tree identities, native binary and build-receipt hashes, and new installation and evidence directories. Its build admission is intentionally pinned to the reviewed originals above. A new Runtime tree or executable requires new build and qualification evidence.

`source/RUN_MAC_PUBLIC_NATIVE_R3.py` is the exact host driver used for the current native execution. `source/RUN_PUBLIC_OBSERVER_CONTROLS_R2.py` is the exact reader-control driver. Their host-specific paths preserve the original invocation. The review program reads the two complete archives at the paths recorded in `verification/ORIGINAL_ARCHIVES.json` and checks the full retained protocol relations without executing project code.

This is a private installation and finite public recovery qualification. System service installation, SSH authentication, remote process execution, Linux manager behavior, ARM HIA NativeRead, whole-Worker qualification, and cross-boot recovery remain separate gates. Credential contents are excluded from the published artifacts.
