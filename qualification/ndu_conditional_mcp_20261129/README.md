# Exact conditional analysis over read-only MCP

This change exposes the existing bounded Rust finite-law compiler as the runtime-only
MCP tool `weight_conditional_compile`. The four mathematical implementation files
are byte-identical to the implementation qualified at
`cdd5f18c9f9e9f5d0d4f54aa7380bf0e2cd4f1c7`. The new adapter has its own source
identity and still needs its own compiled and real MCP qualification.

## Request contract

Pass an object containing exactly two string fields:

- `request_json`: the complete inner finite-law JSON text, after ordinary outer
  JSON string decoding. Its UTF-8 encoding must contain 1 through 65,536 bytes.
- `expected_request_sha256`: the 64-character lowercase SHA256 of those exact
  UTF-8 bytes, including leading/trailing whitespace.

The inner request has schema `hepta.ndu.conditional_compile_input.v1` and the
fields `probabilities`, `increments`, `next_utilities` and
`next_observation_cells`. It retains the original core contract: 2–32 positive
support probabilities summing exactly to one, 1–4 driver coordinates, 1–8 target
coordinates, and the declared contiguous observation partition. Integers and
canonical rational strings are admitted under the 80-bit input bound; floating
tokens and booleans are refused.

Build the inner text without first decoding its numeric tokens as binary64.
For example, the consecutive integers 1180591620717411303424 and
1180591620717411303425 must stay distinct. Bare numeric `-0` remains an admitted
integer zero while its original spelling remains part of the byte commitment.
Canonical rational string rules remain unchanged, including refusal of the
string `"-0"`.

The outer request parser handles this text only as a string. After the explicit
byte and SHA gates, the adapter passes its original bytes directly to the
existing `evaluate_bytes_with_deadline` API.

## Result and refusal semantics

Both MCP text content and `structuredContent` represent the same JSON object
with schema `hepta.weight-conditional-compile.mcp.v1`. Its `analysis` member is
the original compiler result, including canonical rational strings, exact
arithmetic accounting and optional-field absence. The outer object adds input
byte identity, compiled source-file identities, the adapter identity and bounds.

An invalid inner input returns the original `DENY` result and MCP
`isError=true`. Outer byte, digest and schema admission failures are tool/RPC
errors. A valid mathematical refusal, such as `DENY_NONADAPTED_DRIVER` or
`DENY_SINGULAR_CURRENT_PROFILE`, is a successfully completed analysis and
returns `isError=false`. The same applies to `REQUIRES_*` results. Inspect
`analysis.status`; transport success never grants edit authority.

Every outer result retains:

- `source_law_and_observer_verified=false`
- `shared_parameter_head_solved=false`
- `actual_checkpoint_tensor_binding="UNAVAILABLE"`
- `checkpoint_edit_authorized=false`
- `stochastic_fbsde_global_qualified=false`
- `external_efficacy_claimed=false`

The supplied probability law, observation partition and utilities remain caller
declarations. A compiled coefficient is conditional on them. Source hashes
identify embedded source bytes, not the complete executable, an authenticated
environment law or an actual checkpoint. The operation does not read a model,
evaluate a neural network, publish an edit or deploy anything. Existing runtime
request-audit behavior remains the server's existing contract.

## Bounded execution

One process-wide, nonqueued worker accepts this tool's computation. Its owned
semaphore permit stays inside the blocking closure through result serialization,
including if the asynchronous caller is cancelled. A single cooperative
five-second deadline starts at admission and is passed into the unchanged core.
It cannot forcibly interrupt an individual integer operation and is not a
hard real-time guarantee.

The original core retains 16,384-bit normalized intermediates and 200,000
explicit exact arithmetic operations. Its output remains bounded to 1 MiB.
The new envelope is bounded to 1 MiB plus 16 KiB. Text and structured content
are both included in the final serialized MCP result check against the existing
8 MiB runtime limit.

## Validation and retained evidence

The initial draft and exact registration/test changes remain at source-preparation
commit `0d8d913d4913255fcb23c4827f009b8d6687cc66`, a direct child of the frozen
compiler source. The source-only preparation run was:

https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/46246501175

It completed Rust 1.95 formatting, the normal canonical ledger assembly and the
original `check-mapping` CLI without compilation or native-analyzer execution.
All four core source files were checked before and after formatting.
The original 229 tool rows and every qualification field are identical.
The ledger changes only the module/server/server-test byte identities and the
overall source-manifest digest. This does not create REA equivalence or qualify
old receipts.

`source_preparation/ORIGINAL_ARTIFACT.zip` retains all 45 original files, including
initial/formatted sources, full command streams, versions, complete diff and
normal mapping result. The archive is 392,469 bytes with SHA256
`175f83a792994312410346a25d00cdade18318760b996c9107a6c529c5d0e655`.
The complete original diff is also preserved losslessly as base64 so its context
line whitespace does not become repository formatting damage.

Five new adapter controls cover raw integer/negative-zero/whitespace preservation,
UTF-8 byte and digest admission, invalid input versus mathematical refusal,
cooperative deadline and bounded encoding, and cancellation admission ownership.
One real in-memory MCP integration test checks registry/schema/annotations,
structured/text equality and raw transport behavior with refusal cases.
These are integration controls for the new route, not a rerun of the frozen
32-case Python/native qualification.

The unchanged full repository CI is required in both feature configurations.
A separate finite real-stdio MCP plan will bind the exact source/tree and
standard CI's original packaged executable before execution. No result for that
future execution is asserted here; no Python oracle rerun, training or
checkpoint payload is part of this interface change.
