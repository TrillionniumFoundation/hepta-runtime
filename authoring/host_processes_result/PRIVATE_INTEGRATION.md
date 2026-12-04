# Private host-processes graph integration

This is a source integration plan. Global slots and the public frontend selector
remain unassigned. The gateway has an actual native qualification with simulated
children; the result pipeline currently has a source-only authoring preview.
Neither result execution nor the combined graph is qualified by that preview.

## Fixed graph and result boundaries

All words below are little-endian u64. HIA leaves use the standard six-buffer ABI.
The parent selects the global slots from the final integrated source inventory;
the local child numbers below are already part of the qualified gateway contract.

| Parent / local role | Fixed owner | Request | Return / delivered extent |
| --- | --- | --- | --- |
| Public frontend | `host_processes_call` | `[HPCGQ002 or HPCGQ003,1,json_len,context_present,context_len,0]+canonical_map+context` | Return32; `HRCFGM01` declares complete text extent |
| Call / 0 | `host_processes_params` | `[HPPRQ001,json_len,1]+canonical_map` | Return256; classify `HPPRR001` and its declared host/error extent |
| Call / 1 | Installed configuration owner | Exactly `[HRCFGQ01,16,0]` | Full `HRCFGM01` extent with immutable `HRCFGI01` snapshot |
| Call / 2 | `host_processes_config` | `[HPCFQ001,host_len,owner_response_len,0]+host+full_response` | Full `HRCFGM01` extent; success body `HPCFI001,platform,target_len,target` |
| Call / 3 | Owned process capture | `[HPCPQ001,platform,target_len,32,20000000000,0,0,0]+target+[HPNQ0001,after_pid,limit,0]` | Return64; capture descriptor supplies full `HPCPR001` extent |
| Call / 4 | `host_processes_result` | `HPRRQ001` capture header with target length at56, then stdout, stderr, retained target | Full `HRCFGM01` extent |
| Result / 0 | Existing `serde_error` | `[HSJERQ01,1,stdout_len]+original_stdout` | Full `HSJERR01` diagnostic extent |
| Result / 1 | Existing `serde_json` | `[HSJVAL01,1,stdout_len]+same_original_stdout` | Compact canonical byte length |
| Result / 2 | `host_processes_result_pretty` | `[HPRPQ001,1,canonical_len]+canonical` | Pretty byte length |
| Result / 3 | `host_processes_result_error` | Original `HPRRQ001` frame | Full `HRCFGM01` error extent |

The gateway returns parameter errors as status2; configuration and original
handler errors use status1. Successful text uses status0. The result continuation
returns the full envelope extent even though the outer gateway returns32.
The dispatcher must preserve these distinct return contracts.

The result graph executes child3 only for transport errors or nonzero raw Unix
wait status. A successful process executes diagnostics first. A diagnostic error
finishes immediately; a valid Value proceeds through canonicalization and lexical
pretty formatting. Only original stdout is deserialized. Canonical output must
never pass through a second Value deserializer because sorting can move an
ordinary `$serde_json::private::RawValue` key to first position.

## Authority and complete configuration

The canonical map comes from the existing MCP argument owner. Params must retain
its original serde field behavior, after_pid default0 and limit default64 clamped
to1..128. The complete installed snapshot comes only from internal operation16;
public arguments cannot supply a snapshot or SSH target. Configuration applies
exact configured-name lookup, operator mode, then allow_execute, in that order.

The new native_jobs schema, identity validator, startup validator, installed
owner, and snapshot projection must form one compatible set. Physical host
field20 preserves the nineteen existing field offsets, but the old identity
validator correctly refuses a twenty-field arena. The previously qualified
process projection uses that old validator. It therefore needs an explicit
paired derivation and fresh native controls against the new schema before use
with the extended owner. Retaining an old lossy snapshot to make the projection
pass would not close configuration parity.

The retained configured target, after_pid and effective limit are immutable
owned gateway data across all later calls and growth. The current Linux capture
wire rejects platform1. Do not route a macOS configuration to the Linux helper;
Darwin completion remains a separate platform gate.

## Asynchronous capture and memory ownership

Capture is a dedicated effect boundary, not a six-buffer HIA leaf. Its private
entry is `host_processes_capture_step(context4096,hub,request,extent,mode,desc32)`.
Mode0 starts, mode2 resumes, and mode3 drops the caller future. The descriptor is
`[return_code,owned_output,output_extent,output_capacity]`. WAIT is `0xffffffdf`;
dropped is `0xfffffff7` with zero output extent. Capture runs one fixed native
helper through the unchanged SSH owner, with the original20-second deadline and
8MiB limit per stream. No public field selects executable bytes or code addresses.

While capture is pending, preserve the request bytes, its address, the extent,
the context and the hub identity. A scheduler detach must retain their backing
mappings. Do not move or reuse the gateway workspace under that outstanding
borrow. On completion, preserve the owned capture output until it has been
copied or transferred to a durable delivery cache. Only then may gateway growth
move its workspace. Delivery retries return the cached result for the same
sequence; they must not submit another process.

The capture adapter copies the original capture result before releasing its
caller reference. Release consumes that reference even when final request
munmap fails. The candidate therefore clears handle+24, marks phase3 and stores
the physical error+464 immediately after release. A second drop or reset cannot
release that reference again. The separate actor still owns kill/wait/reap.
Cancellation and EOF must call this same owner teardown; they do not authorize a
second PID-based kill/wait path. A dropped capture bypasses all result children.

Both HIA continuations preserve an immutable input loan until settled. For each
CALL the dispatcher validates fixed parent/child identity, magic, sequence,
request/response bounds and reserved words. `0xffffffcd` requests redelivery;
`0xffffffd0` requests HGRWS002 growth while preserving existing state bytes.
The result continuation uses HPRGA001 and the call gateway uses HPCGA001; their
descriptor storage and per-sequence result caches cannot alias.

## Concrete shared-integration changes

1. Derive the current public frontend with a checked whole-program inverse for
   tool_kind, prepare, after_tool, binary_request_magic and the existing prepared
   request selector. The historical health author demonstrates this pattern;
   its slot numbers are not assignments for the current tree.
2. Add fixed child tables for call roles0..4 and result roles0..3, with distinct
   HPCGA001/HPRGA001 descriptor admissions. Extend the actual nested continuation
   chain allowlist to the call-to-result and result-to-JSON/pretty/error edges.
   Never admit arbitrary source pointers through the generic child path. Check
   any byte-sized global target table against the final slot range.
3. Add a dedicated HPPRR001 result classifier. The health classifier at
   `authoring/host_health/public_params_boundary.S` rejects words24 and32 as
   reserved. For process params they are after_pid and effective limit: retain
   their values and validate u32 /1..128. Preserve the existing status0..4,
   host/error extent, requested capacity and resource semantics.
4. Route installed configuration query16 to its complete snapshot classifier.
   Route the outer call to the existing text gateway classifier, the result
   continuation to full HRCFGM01 framing, and capture to the dedicated owned
   effect dispatch/resume path. No generic length interpretation can substitute
   for the different header-only and complete-extent return contracts above.
5. Allocate the admitted JSON owners' full256MiB workspace and64MiB canonical
   output capacity. The private pretty leaf accepts up to64MiB canonical input
   and negotiates its measured output capacity. Bind the current raw_value-correct
   serde_json source SHA `ef9dd3a567acf523257c4245c022b8cefa9b3ddb83075e826f129b1a1f341d18`;
   an older image does not satisfy that source identity.
6. Derive process-specific owned context, scheduler detach/restore/retire and
   destroy paths from the current health/read ownership pattern. Retain fixed
   capture20s and32-byte helper input. Health's10s, empty input and257-byte output
   specialization is not a usable process capture adapter.
7. Assign pending-node fields from the final declared interval inventory. Run
   the complete PN layout guard after all adapters; audit3888..3912 and current
   scheduler fields must remain disjoint. Preserve assembler equiv guards and
   reject unknown/duplicate declarations. Do not update fixed node offsets from
   an earlier branch snapshot.

## Bounded acceptance order

First qualify the new result continuation and all four actual native children
against the frozen original Rust result tail, including raw status128/65536/
high bits, exact8MiB boundaries, malformed UTF-8, raw_value ordering, growth and
cached redelivery. The source-only preview is not evidence for this step.

Next qualify the paired extended configuration graph and the actual transport,
including its final-release fault control. Then run a private combined graph
with actual params, installed snapshot projection, native helper/SSH capture
and all result children. Include permission failures before zero submissions,
PID/limit preservation, real timeout, failed process/invalid stdout, large
pretty output, redelivery without a new submission, and cancellation/EOF at
each pending boundary. This uses fixed private roles; public registration is
still unnecessary for those controls.

Finally integrate the public frontend/table/scheduler and run original public
request/result/cancellation controls plus final source/image and PN interval
checks. All build/runtime images must bind the admitted compiler tuple and
source manifests. Original ROG oracle job `1a241e0d063-e37d-a87e` was recovered
through a read-only desktop bridge: exit0, complete durable logs and a matching
terminal witness. Its actual raw-status controls match the retained zero-only
success predicate. The readback receipts retain that historical job; new full
qualification runs are separate observations and do not replay it.
