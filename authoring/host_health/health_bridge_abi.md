# Host health native component bridge

## Scope and authority

The original public operation is `host_health`. Parameters are the exact serde-derived `HealthParams { host: String }` with unknown fields refused. Resolve only a configured host name. The host's `ssh_target` is not an alternate lookup key. Neither execution permission nor a readable path prefix is required for this fixed read-only probe. The original `health.rs` is 4,132 bytes, SHA256 `5a6f8b483ac0a4f077da9aeea975baa03dee7e6f4e62369d4d31967d8bea79bf`.

All integer fields below are unsigned little endian unless specified. Every private input is length-delimited. Every module retains its original invalid/capacity return codes, and the caller must preserve ownership across asynchronous suspension. Module qualification does not qualify the public route; the public gateway, actual SSH behavior, cancellation, and caller EOF remain integration gates.

## Typed parameters

Module `host_health_params_v1.hepta`, source SHA256 `c442c9c8d0ee847c1c2c9da43690f8767ef88218415aac0d3bfe24dad021f450`.

Input: `HHPRQ001` at 0, canonical JSON byte count at 8, request kind 1 at 16; canonical object JSON at 24. The upstream canonical JSON owner must run first, retaining its duplicate-key and JSON-number behavior.

Output: `HHPRR001`, 256-byte header; status at 8, kind 1 at 16, decoded host byte count at 56, error byte count at 72, required capacity at 80. The variable host/error payload begins at 256. Return 256 even when a variable payload follows.

Status 0 means success; 1 is the exact original serde error; 2 requests workspace growth; 3 requests output growth; 4 is unrepresentable size. Workspace is at least `65536 + max(input_bytes, 512)`. Output must initially be at least 256 bytes. Parameters are not permission or configuration authority.

## Installed configuration

New operation 13 on the existing `HRCFGQ01` query ABI. Input is 64 bytes plus configured host-name bytes: operation 13 at 8, body-size `40 + host_len` at 16, zero 24/32/40, host length at 48, path length zero at 56, host at 64. It uses the same installed native configuration owner and does not reread the configuration file.

Response retains `HRCFGM01` at 0, status at 8, zero at 16, payload length at 24, payload at 32. Success payload: `HHCFI001`, platform at payload+8 (0 Linux, 1 macOS), target length at payload+16, target at payload+24. The exact unknown-host error is `unknown host; call host_list for configured names`. Disabled runtime retains the original disabled-tools error.

Source `config_health_owner_span.hepta`, SHA256 `e20b97f0ebcb9b7deaed4f8c491df98e0a778f90b9601a3dc4997277ee371101`. All old query functions and the entry modification have complete inverse proofs. The new module replaces the installed query owner; its configuration descriptors and both owner locks remain held until the original EOF cleanup.

## Fixed command

Source `host_health_command.hepta`, SHA256 `3024ad955f5ca422110cee5193238bb1576b6daae76508d0a2146c8c66436237`.

Input `HHWCQ001`, 64-byte header: target length at 8, environment byte length at 16, environment count at 24, zero at 32/40/48/56; target UTF-8 bytes at 64, then exactly count environment records, each `u64 length + raw bytes + NUL`. Raw non-UTF-8 environment bytes are retained; record framing and embedded NUL are validated.

Output `HRWRR001`, 64-byte header, return 64. Success status 0 at 8, command-frame size at 16, other header words zero, complete `HSDCMD01` command frame at 64. A target containing NUL returns status 1, reason 205, errno 22, with no actor allocation or spawn. A short output returns the original `HGRWS002` output-growth receipt and `0xffffffd0`; capacity below 64 returns `0xfffffffe`; malformed input returns `0xffffffff`.

The command is exactly the original 21 arguments including argv[0]:

`ssh -T -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o RemoteCommand=none -o RequestTTY=no -- TARGET "printf 'hepta-host-health-v1\\n'"`

Stdio flags 42: stdin `/dev/null`, stdout pipe, stderr `/dev/null`. Neither the public request nor the configured target selects an executable, arbitrary command, timeout, or SSH option.

## Native actor

Final actor `health-probe-actor.so`, 551,952 bytes, SHA256 `f0a216ae39b928150467ce533564cdeb597383552f46d440ef6abdefa089e212`. It has no DT_NEEDED and no relocations. It contains the original four shared HIA policies and private health child/I/O adaptations. `ssh_public_exec_path.S` is retained byte for byte; post-fork SIGPIPE is reset to the same default as Rust `Command`.

Offsets from the mapped ELF load bias:

| Symbol | Offset |
| --- | ---: |
| ssh_direct_start | 0x196a |
| ssh_direct_freeze | 0x1cf1 |
| ssh_direct_submit | 0x1d24 |
| ssh_direct_cancel | 0x2373 |
| ssh_direct_result | 0x23c0 |
| ssh_direct_request_release | 0x2454 |
| ssh_direct_shutdown | 0x3ea2 |
| ssh_direct_join_result | 0x40a8 |

Call `start(observer, opaque)` once. A zero observer is valid. Submit arguments are `(context, command_ptr, command_size, stdin_ptr, stdin_size, options_ptr)`. Stdin is empty. The 8-word health options are `[MAX_U64, MAX_U64, 0, 0, 0, 0, 10000000000, 0]`. The first two words deliberately disable a pre-spawn admission deadline; word 6 is the original health timeout duration. The 10-second I/O deadline begins only after successful actual spawn. The health kill-and-wait cleanup has no extra three-second deadline.

Use `ssh_direct_result`, not `ssh_direct_capture_result`. `result(handle, result_ptr)` returns 1 while pending and 0 with a complete 96-byte `HSSRES01` result. Words: magic, size 96, kind, reason, errno, raw wait status, stdout pointer, stdout length, stderr pointer, stderr length, progress, zero. Health stdout is bounded at 257 bytes; stderr length is always zero. Copy/classify stdout before releasing the request. Cancel/release and shutdown must preserve actual child kill/wait custody. Freeze, shutdown, and join are still required on caller EOF.

## Result classification

Input `HHPSQ001`, 64-byte header: result kind at 8, reason at 16, errno at 24, raw wait status at 32, stdout size at 40, zero 48/56, stdout at 64. Kind 0 requires reason/errno zero. Kind 1 with reason 403 is timeout; all other kind-1 results are transport error. For kind 0, any nonzero wait status is SSH failure before considering stdout. Exit zero is healthy only for exactly `hepta-host-health-v1\n` (21 bytes); otherwise invalid response.

Output `HHPSR001`, 32 bytes, return 32; status enum at 8: 0 healthy, 1 timeout, 2 ssh_failed, 3 transport_error, 4 invalid_response; zero 16/24. The workspace is untouched.

## Public value and elapsed time

Source `host_health_value_v1.hepta`, SHA256 `85334bf1984f546aa5f446b809782eca04666110d3a26f3ff26ca0125e7315e2`.

Measure elapsed time with the original monotonic semantics: start immediately after configured-host resolution and before command construction/probe; stop when the probe resolves after required cleanup. Do not replace this elapsed interval with the post-spawn timeout clock. Carry seconds and nanos separately with correct borrow normalization.

Input `HHVQ0001`, 64-byte header: result enum at 8, elapsed seconds at 16, elapsed nanoseconds at 24, configured host-name length at 32, configured platform at 40, zero 48/56, UTF-8 host-name bytes at 64. Workspace must be at least 8192. Output is `HRCFGM01` with the complete original pretty JSON body. Float conversion and formatting reproduce `(elapsed.as_secs_f64() * 1000.0)` and original JSON behavior. Preserve original unknown-host/parameter error treatment separately from a healthy/timeout/SSH/transport/response result.

## Qualified components

- Values: 3,064 complete original values, 452 capacity cases, 84 ABI refusals.
- Parameters: 159 original accepts, 870 original refusals, 24 capacity cases, 48 ABI cases.
- Installed configuration: 48 original lookups, 48 retained queries, 32 malformed queries, 4 disabled queries; empty-host startup refusal, eight retained leases and eight EOF releases.
- Command: 92 full original frames, 4 growth, 6 capacity, 76 ABI cases.
- Probe: 67 actual original Tokio/HIA process cases, 3 lifecycle groups, 94 result ABI cases; 74 requests allocated/freed and 71 children spawned/reaped.
- PATH execution: 30 actual original/HIA cases, exact recorded argv/environment/stdio bytes; 29 requests allocated/freed and 22 children spawned/reaped. This includes real argv/env E2BIG, NUL early refusal, executable lookup failures, ENOEXEC fallback, raw environment bytes, relative/empty/long PATH, and absent PATH.

Full original sources, locks, oracle executables, complete command frames, policy journals, build manifests, and actual process receipts accompany the preservation archive. Public-route qualification and whole-stack replacement remain false until their distinct integration gates pass.
