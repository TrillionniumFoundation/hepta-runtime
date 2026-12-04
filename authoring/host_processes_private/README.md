# Private native `host_processes` graph

This folder composes the separately qualified HIA components into an actual
private graph. The independent driver is
`tests/hia_native/host_processes_private.py`. It maps the admitted native
images, supplies borrowed buffers and acknowledged child results, and compares
the output with the pinned original Rust oracles. The gateway and result HIA
continuations decide child order, error propagation, growth and redelivery.
The driver implements no substitute parameter, permission, command or JSON
policy.

No public selector or global image slot is assigned here. The existing public
scheduler integration is a separate composition step. Python and Rust are
qualification tools in this private graph; the executed product components
are native HIA, the retained native SSH owner, OpenSSH and the native Linux
process helper.

## Fixed private roles

| Gateway role | Actual child | Return extent |
| --- | --- | --- |
| 0 | `HostProcessesParams` HIA projection | Return 256; complete host/error body comes from checked `HPPRR001` lengths |
| 1 | Installed configuration owner, query 16 | Complete immutable `HRCFGM01` response from the real owner process |
| 2 | Paired `native_jobs` configuration projection | Complete `HRCFGM01` response; configured name and permissions retain original order |
| 3 | HIA command plus native SSH capture owner | Return 64 with separately checked complete `HPCPR001` extent, or caller-drop sentinel |
| 4 | HIA result continuation | Complete `HRCFGM01` status/body response |

The result continuation has its own local roles 0 through 3: original serde
diagnostics, original serde canonical Value, HIA pretty formatting, and original
transport/status error projection. Its action magic is `HPRGA001`; gateway
actions use `HPCGA001`. Neither descriptor namespace is a global selector.
Both serde children consume the original captured stdout. The canonical output
is formatted directly, preserving the original once-only RawValue behavior.

## Actual configuration installation

`build_config_probe.py` derives the configured probe from the complete pinned
`scripts/config_mcp_grow_adapter.S`. It compiles the
owner, filesystem and seven regex images with the admitted D6056 compiler and
uses the three already qualified extended configuration images. It packs the
eleven fixed images into a private static ELF. The two private adapter changes
replace newline MCP framing with a length-framed, exact op16-only query and
write the complete owner response. Reversing those changes reproduces the whole
retained span adapter; allocation, relocation, completion delivery, startup and
teardown remain unchanged. The six unused MCP/execution/publication call holes
are bound to an explicit refusal stub. Packing changes only ELF extents and
fixed call displacements. The report binds every source, manifest and image
and rechecks the captured bytes. A pinned prior image build can be reused after
full manifest/source/image/compiler checks; a new build can compile all members.

The configured executable receives `--runtime-config PATH` and performs the
original native startup, filesystem validation, installation and lock
retention. The driver writes only its own configuration fixture. It does not
seed an installed arena or accept configuration through tool arguments.
Query 16 retrieves the retained complete arena after installation. The
controls mutate the fixture file afterwards, verify identical snapshot bytes
and stable file-descriptor counts, and verify both lock files remain held
until native EOF teardown releases them.

A separate absent-config fixture selects the original kind-4 initialization
event with an empty input span. Its two additional adapter changes have a
complete inverse: choose kind 4 at startup and treat its successful completion
as startup completion. Its private op16 dispatch and original EOF teardown are
retained.
This fixture does not open its deliberately absent configuration path.

The retained span machinery is exercised with bounded configuration fixtures.
This does not replace its separate full growth qualification. The first private
probe build paired the legacy fixed-carrier adapter with the span images. Its
startup exited 111 before any gateway call. That failed receipt is preserved;
the corrected probe uses the span adapter's owned buffers and completion-delivery
protocol. No production source or query gate was changed to make the fixture pass.

## Pending ownership and delivery

The capture adapter borrows the actual child request inside the gateway's
workspace. The driver retains that allocation, verifies the request on every
resume, and checks the whole parent workspace is unchanged after capture.
It verifies different pointers or extents cannot resume or drop a live request.
The native capture context keeps the original 20-second deadline.

A completed response is copied into a per-sequence delivery cache before its
native capture context is reset. If the HIA continuation asks for larger
workspace or output, only that cached response is delivered again. The actual
child is not invoked again. Outer and nested effects are checked separately,
and every child invocation has a recorded request identity and response extent.
The drop sentinel bypasses the result child. Native SSH allocation/free and
spawn/reap counters must balance at the end of each invocation.

The actual SSH fixture uses a private temporary daemon, ephemeral keys, an
owned forced-command gate and a configured alias. Readiness is authenticated
through the exact forced-command sentinel after daemon reload. A normal case
executes the HIA-produced bootstrap and exact native helper bytes. Controlled
stream cases drain the complete stdin before returning test stdout/stderr so
the fixture does not introduce an early-write failure. Delay cases test real
SSH cancellation and the actual 20-second timeout. Only the owned remote delay
fixtures are cleaned by their captured process-birth identities.

## Qualification and scope

The driver covers parameter/type and permission refusals before SSH, exact
configured-name lookup before target aliases, retained `native_jobs` fields,
unconfigured owner behavior, the actual Linux helper, defaults and integer
boundaries, original RawValue behavior, invalid JSON, nonzero status with lossy
stderr, large-response growth/redelivery, spawn-error target context, caller
drop and the original timeout. The Rust parameter oracle provides the canonical
argument-map bytes, the Rust configuration oracle supplies policy observations,
and the original Rust `process_rpc` result tail supplies exact output text.
Python JSON is used only for fixture/report transport and the stable-process
sanity check, never as the result parser or pretty-print oracle.

Actual qualification receipts belong under `qualification/`. A successful
private graph receipt must not be described as public scheduler qualification,
Darwin support, or complete runtime replacement. The separate diagnostic
script records the earlier transport fixture investigation without modifying
the product capture policy or attributing a cause that was not reproduced.

## Actual full-graph result

ROG job `1a24229dfba-e37d-ac87` completed all 25 cases in 21.97 seconds using
the frozen images and original Rust oracles. The native qualification SHA-256
is `6915cf643364e8e80c37b8858dcf5dce1b5d12d1997ca84312aaa05bd495434a`.
There were 88 actual outer child effects and 45 cached redeliveries, plus 25
nested effects and three nested redeliveries. SSH allocation/free counts were
12/12; spawn/reap counts were 11/11. The actual timeout produced original
reason 703 at 20.00083945 seconds. Caller drop bypassed the result child.

The installed owner served 24 queries, retained its identical 7,871-byte
snapshot after the configuration file changed, and released both locks on EOF.
The complete 58-member readback includes all original observations, manifests,
compiler admission, worker terminal records and the three earlier private
fixture failures. Each member and every transfer chunk was hashed again.
The durable exit digest matches its terminal witness. The export allowlist
contains no fixture key files or credential bytes.

`qualification/RESULT.json` states `PASS_NATIVE_PRIVATE_GRAPH`. Public routing,
the current catalog composition and the public scheduler are separate gates.
No source compiler, image, parameter rule or permission check was changed to
make this qualification pass.
