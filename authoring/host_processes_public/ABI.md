# Process inspection call orchestration

This HIA module composes fixed child roles without registering a public selector.
It derives the complete retained `extract_gateway` continuation with an exact
whole-program inverse. Entry, request ownership, child sequencing, delivery
retry, buffer growth, finish, and dropped-result behavior remain unchanged
apart from four private magic words. Native tests use simulated child replies;
that establishes orchestration behavior, not the concrete SSH transport or
strict JSON/result policies.

All integers are little-endian u64. The module entry uses the standard six
buffer ABI. The public-shaped request has a 48-byte header:
`[HPCGQ002 or HPCGQ003, 1, canonical_json_bytes, context_present,
context_bytes, 0]`, followed by canonical object JSON and optional retained
context bytes. The original caller must retain this immutable input loan
through all resumes. New state magic is `HPCGS001`; child descriptor/ACK magic
is `HPCGA001`.

## Fixed local child roles

| Local child | Request | Successful response |
|---:|---|---|
| 0 | `HPPRQ001`, JSON length, kind1, canonical JSON | `HPPRR001`,256-byte header and decoded host; return256 |
| 1 | Exactly `[HRCFGQ01,16,0]`,24 bytes | Full immutable installed-owner `HRCFGM01` response; return extent |
| 2 | `[HPCFQ001,host_len,owner_response_len,0]` +host+full owner response | `HRCFGM01` containing `HPCFI001,platform,target_len,target`; return extent |
| 3 | Capture request below | Capture result below; return64 |
| 4 | `HPRRQ001` capture fields and bytes plus retained configured target | `HRCFGM01` with original pretty JSON or exact handler error; return extent |

The params result's after_pid at24 and effective limit at32 are retained in
the owned params region across configuration calls and every growth retry.
The orchestrator checks u32 range and limit1..128. Parameter errors finish as
status2; configuration and result errors finish as status1. No capture is
issued before configured-name lookup, operator mode, and allow_execute pass.

Capture input is a 64-byte header:
`[HPCPQ001,platform,target_len,32,20000000000,0,0,0]`, then configured target
bytes, then the exact32-byte helper request
`[HPNQ0001,after_pid,effective_limit,0]`. The20-second timeout is fixed policy,
not caller input. Platform0 denotes Linux,1 macOS. This module does not supply
a macOS helper or choose an arbitrary executable from request data.

Capture output is a 64-byte header:
`[HPCPR001,kind,reason,errno,raw_wait_status,stdout_len,stderr_len,0]`, then
stdout and stderr bytes. Kind0 denotes completed process status and requires
reason/errno zero. Kind1 retains the original actor's failure reason/errno,
including timeout reason 403.

The result leaf receives `HPRRQ001` with the same fields, but word 56 contains
the configured target length. Its payload is stdout, stderr, then the retained
configured target bytes. The gateway supplies this target from configuration;
it is needed for the original `failed to start ssh for {target}` error. All
capture fields and stdout/stderr bytes remain unchanged. The result leaf owns
the original process_rpc
semantics: failed status before JSON parsing, lossy stderr where the Rust
error does so, strict `serde_json::Value` parsing of successful stdout, and
`serde_json::to_string_pretty` on the parsed value. This orchestrator preserves
all capture fields and bytes; its fixtures do not implement those policies.

`HRCFGM01` is `[magic,status,0,payload_len]` plus payload. Child4 uses status0
for pretty JSON and1 for exact handler error. The gateway returns32 with the
same envelope and variable payload. A capture child return `0xfffffff7` with
zero extent finishes with that dropped code and never calls the result leaf.
The outer actor still owns actual cancellation, kill/wait, and request release.

## Retained continuation protocol

`0xfffffff0` requests a fixed local child. The112-byte descriptor lives at
workspace256: magic,sequence,child,delivery_retry,request_offset,request_len,
response_offset,response_capacity,ack_sequence,child_return,zero,zero,
response_extent,zero. Offsets are relative to the gateway workspace.

The caller acknowledges only the same sequence and fixed child, preserving
request offset/extent and response bounds. A child result larger than the
response capacity is acknowledged with code `0xffffffcd` and its required
extent. The retained owner requests growth and redelivery of that same result;
the child operation must not execute again.

`0xffffffd0` emits a32-byte `[HGRWS002,kind,needed,0]`: kind1 workspace,
kind2 output,kind3 unrepresentable resource. Grow by preserving existing bytes
and resume the same request. Output initially needs32 bytes; the original
owner requests at least4096 bytes workspace. The state machine retains exact
input-header, descriptor, sequence, reserved-field and growth admission checks.

## Integration work still required

The main integrator assigns global slots and a public frontend selector only
after all leaves qualify. Add a dedicated `HPPRR001` result classifier: the
existing health classifier rejects after_pid/limit as reserved words. Register
the fixed five-child graph and process-specific capture namespace, preserve
owned descriptor/continuation teardown, and run the final PN layout guard
after all current adapters. Public cancellation/EOF, real20-second capture,
Linux/macOS helper installation, exact result formatting, config snapshot
completeness, and final public-route qualification remain separate gates.
