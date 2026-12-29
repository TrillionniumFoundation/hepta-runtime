# Native HIA reader for one complete SDK qualification

This experiment accepts a single scripted protocol. The producer is the
unmodified `hia-asm.v2` path of `scripted_loop` from Hepta
`632c7a928a762b2de842fed56f4d658ad07ff675`. The subject is the exhaustive
unsigned byte transform with wrapping addition of seven. The objective is
the size of the emitted shared file. Neither a latency claim nor a positive
return after search costs follows from that objective.

## Repeat in a private build

Use Linux x86-64, a trusted clean checkout, the existing SDK qualification
dependencies and fresh local artifacts. Keep the default canonical SDK
profile with no selected production components. The test creates and closes
its own temporary SQLite store. It opens no listener and contacts no Worker.

- `ROOT` is the pinned Hepta checkout.
- `DIRECT` contains the pinned flat images from the wide direct build,
  including `mcp_canonical.raw` and `sha256_stream.raw`.
- `CONTROLLER_FLAT` contains the corresponding `agent_verify_response_schema`.
- `G3` contains the executable `flat` with SHA-256
  `c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0`.

The sibling `check_hia_native_sdk_loop.py` must have SHA-256
`58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7`.
Run from the Runtime checkout.

```sh
python3 -IB tests/check_hia_protocol.py "$ROOT" "$DIRECT" "$CONTROLLER_FLAT" "$G3"
```

The optional developer check below expands the fixed phase rules and
catalog tool names into the exact checked-in HIA source. The Node script
reads only the public catalog and never sees a request or response.

```sh
node tests/render_hia_protocol.mjs "$ROOT" | cmp - tests/protocol_transcript.hepta
```

The executable test assembles the checked-in HIA via `G3/flat assemble`.
It requires SHA-256 `4b4cb40e5e0e2f1bfaa9cd03075f42fb0cdfd40ea333d1d745f2528145d2bae3`
for the 293960-byte source and
`ae13156a584b7fb7191cb6d0067fe98fef70d8aff7b564a01d50aded893eeb32`
for the 254434-byte flat program before mapping it for execution.

## What the combined reader checks

The harness observes actual buffers at the seven native SDK boundaries
during initialization and all twelve public tool calls. The domain service
is the reference Python implementation. Each part of the reader must
succeed, including a second replay after the negative controls.

| Part | Evidence required |
| --- | --- |
| HIA transport and phase checks | Exact initialize and initialized exchanges, sequential numeric IDs, tool names, offsets, matched admitted arguments, the role-16 route of the twelfth tool, the error flag, text escaping and exact structured reply bytes. |
| HIA business checks | Catalog, four paginated reads with cursor continuity, eight issued uploads, both contexts, source imports, inspection, checks marked proved, distinct built images, verification and build receipt identity, measured improvement, adoption followed by a stale generation refusal, rollback, and a final slot observation without authority. |
| Native canonicalization and hashing | Rebuild each request journal digest from the admitted arguments and tool. Check the eight fixed uploads and reassembled pages of the manifest, inspection, measurements and full cost ledger against the issued content references. Hash the trace and compare the native digests with Python. |
| HIA measurement checks | Reconcile the evaluation's two artifacts, context, workload and objective. Walk all 256 workload rows, recorded observations, two VM reports and two native reports in order. Compute the wrapping result for every input. Reject inconsistent return copies, incomplete coverage, incorrect file-size ordering and inflated claims about proof scope or complete costs. |

The chosen baseline and rewrite are explicit inputs. The generated HIA
does not choose the rewrite. The client supplies known workload and
objective hashes, splits the frames, decodes typed page content and passes
the original JSON bodies to HIA. The two native digest components operate
on those bytes. The test assumes the existing admitted JSON and schema
boundaries and the fixture's compact field order. It cannot authenticate a
producer, prove the Python service or assembler correct, verify arbitrary
MCP traffic, issue a live receipt or grant execution authority.

## Framing and controls

The HIA image accepts two bounded inputs. All length fields are unsigned
64-bit little-endian. At most 16 MiB of input is accepted with 512 bytes
of scratch and 24 bytes of output. A rejected input writes no receipt.
Scratch remains private and is discarded.

- `HIATR001` precedes the ordered exchanges. Each record contains four
  lengths for request, admitted arguments, domain bytes and reply, then
  64 bytes of route, 64 bytes of ASCII journal digest and the four payloads.
  Both handshake records have zero route and digest areas. Success reports
  exchange count, terminal phase 31 and input size. There are at most 99
  exchanges and page count can vary.
- `HIADOC01` precedes six lengths followed by the exact measurement, cost
  ledger, workload, evaluation arguments, second context arguments and
  objective bodies. Success reports 256 cases and both observed file sizes.

`refusals` lists transport and workflow controls, including changed
cross-record identities with both response encodings updated together.
`binding_refusals` isolates three internally consistent transport frames
whose journal digest, uploaded bytes or page contents fail independent
digest binding. `semantic_refusals` tests the decoded evidence directly,
including a wrong candidate value in both copies of case 255. These controls
run against private copies after the original service has closed. A failed
control or a failed positive replay terminates the test.

The report contains aggregate counts, program identities and a digest of
the observed transcript. Digests and time intervals can vary with each
fresh store. Raw frames, user identities, machine paths and operation
keys are excluded. The two `native_replays` timings cover only the native
transport entry, while `binding` also includes native document checks on
the first pass. Wall time includes setup, SDK execution, both passes and
all controls.
