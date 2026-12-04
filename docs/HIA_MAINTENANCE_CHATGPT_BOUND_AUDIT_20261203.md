# ChatGPT authentication and the frozen maintenance token bound

## Conclusion and scope

The missing condition is a verified **provider contract for complete input
counting and a hard output bound**, together with the complete original CLI
ingress. An API-key-shaped configuration slot alone does not establish that
contract. No credential was opened or copied for this audit, and no input-count
or generation request was sent.

The experiment remains fixed at gpt-6.1-sol/high, eight historical tasks,
two strategies, four maintenance decision rounds, 125,000 conservative tokens
per cell, 2,000,000 across sixteen cells, and the original 1,800 seconds plus
three seconds for cleanup. Training exposure remains unknown. A successful
component or inspection control is not an executed maintenance comparison.

## The three distinct official paths

| Path | Established evidence | Consequence for this experiment |
| --- | --- | --- |
| Existing official Codex 0.144.1 ChatGPT login | The normal login-status command established ChatGPT login on Desktop. Exact upstream source selects the historical ChatGPT Codex base URL. The ordinary Responses request struct has no output-cap field. | Login is usable authentication evidence, but neither an input-count contract nor a per-request output bound. The historical server's count/cap support has not been tested or established. |
| Public Sign in with ChatGPT plan usage | Current official documentation supports eligible OAuth inference through the public Responses endpoint and expressly excludes the output-cap and truncation parameters required by this experiment's present reservation scheme. | A new public SIWC login does not close the documented output-bound gap. This is a protocol-documentation finding, not an observed HTTP rejection. |
| Standard public Responses API contract | Official token-counting documentation describes a pre-generation input count and an output limit covering generated tokens, including invisible tokens. | This supplies a documented conditional mechanism. The actual account, frozen-model routing, full usage and original CLI integration still need qualification before any trial. |

The [official SIWC preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)
apply to ChatGPT plan usage through the public API, including Codex app-server.
They list `max_output_tokens` and `truncation` as unsupported request fields.
The app-server interface also does not accept arbitrary Responses parameters.
Accordingly, changing an app-server configuration field cannot be treated as
server enforcement of the required limit. This paragraph describes the
published contract, not a request made with the user's session.

The [official SIWC inference guide](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)
directs that integration to the public Responses endpoint, rather than
ChatGPT backend endpoints. It distinguishes an account-specific model catalog
from a bundled or cached app-server catalog. Its examples use OAuth through
SDK `apiKey` fields; a field name therefore cannot prove the credential's
server-side contract. No account catalog was queried here, and an example
model slug is not evidence that this particular account can serve it.

The [official general token-counting guide](https://developers.openai.com/api/docs/guides/token-counting)
documents `POST /v1/responses/input_tokens` and counting the full request,
including tools. It also states that the output limit includes non-visible
generated tokens. The guide does not, by itself, override the SIWC-specific
restrictions or establish count-endpoint support for the historical Codex
backend. This audit therefore keeps those applicability questions separate.

## Exact source facts and local refusal

The upstream authority is
[openai/codex@44918ea10c0f99151c6710411b4322c2f5c96bea](https://github.com/openai/codex/tree/44918ea10c0f99151c6710411b4322c2f5c96bea),
tree `6c4d9c247f20ef879c8572eec76798edf9e96425`.
All 5,389 original source files are covered by the existing full-source
applier checks. The local import has the same complete Git tree and is
identified separately from the original commit.

- [model-provider-info/src/lib.rs](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/model-provider-info/src/lib.rs)
  defines the historical ChatGPT Codex base URL
  `https://chatgpt.com/backend-api/codex`, alongside the standard public API
  route. Those are distinct endpoint/auth profiles.
- [codex-api/src/common.rs](https://github.com/openai/codex/blob/44918ea10c0f99151c6710411b4322c2f5c96bea/codex-rs/codex-api/src/common.rs)
  defines `ResponsesApiRequest`. Its original struct does not carry
  `max_output_tokens` or perform an input-token-count admission.
- The independent experimental bridge's `StandardApiKey` tag records origin
  in official API-key/configured-key resolver branches. It is not a server
  attestation, and an opaque bearer value is not an authentication-family
  proof. Generic bearer, header, ChatGPT and agent-identity paths do not gain
  this tag merely by asserting it in a request.
- The current experimental `BoundedResponses` constructor requires the
  admitted tag and the exact public API origin before count or generation.
  That is a **local refusal**. It must never be reported as a remote provider
  returning a particular error code.

The raw bounded source search and its command results are preserved in
`evidence/stage6-chatgpt-count-cap-source-audit.json`.
No search of a credential store or provider session was used.

## Why post-response usage and cancellation are insufficient

For a complete input count (I) and an enforced output limit (M), the current
conservative reservation is (I+2M). It includes cached input and reserves
enough to charge reasoning output again. The observed charge is full input
plus output plus reasoning output; every field must be present and bounded.

A stop after receiving usage cannot bound the request that already ran.
Closing a stream does not independently establish the amount of hidden
reasoning already generated or the final server-side stop point. Missing or
invalid usage keeps the full reservation and halts the cell. No value is
silently converted to zero. A future independently justified model-wide bound
would require its own explicit authority and arithmetic; none is assumed here.

The existing local ai395 Responses gateway is a separate source-level finding:
its inspected source fixes a different local model, lacks the required input
count route and allows internal regenerations. This does not establish a
runtime rejection by any official OpenAI route. It cannot be silently
substituted for gpt-6.1-sol/high.

## Continuing implementation without a model probe

The original CLI inspection path reuses `codex_exec::run_main` and its
in-process app-server. It captures the complete original request before auth,
counting or inference and refuses the alternate HTTP, WebSocket, realtime
and file-upload paths. A private campaign identifies all sixteen slots,
the original registration, parent programs, requirements, independent oracle
authority, native evaluator and distinct CLI image.

The independent inspection reader has eleven actual controls, including
missing/duplicate/foreign tools, changed tool schemas, private-data projection,
original permission arguments and file replacement. Positive source admission
also verified the actual eight-task registration and eleven native evaluator
sources. The 1,842 per-task inventory entries contain exactly 765 unique
content blobs; the original cohort was not changed.

The separate CLI build remains subject to its original project tests and
image/source closure. The retained first compile failure, launch-unknown
reconciliation and original 1,800-second Bazel-lock HOLD are separate evidence.
The inspection-only reader does not authorize generation. Complete raw-wire
persistence, one live budget authority throughout the original model/tool
loop, actual provider applicability and the sixteen-cell cost-ledger join
remain required before the first model request.
