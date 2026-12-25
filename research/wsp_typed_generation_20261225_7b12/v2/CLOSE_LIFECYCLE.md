# Original-owner close and historical observation

This v2 is an independent source revision. The v1 source freeze and its explicit
zero-dispatch hold remain unchanged. The HIA function, 226-case workload,
expected values, journal CAS and 462-native/452-VM qualification menu are
byte-identical. The additional tests are non-model Dispatcher and metadata
fixtures within the original CPU and wall budgets.

## State and authority

| Retained state | Permitted operation | Cleanup handling |
| --- | --- | --- |
| Active, bound Session | Closed typed command set through the original binding | Original generation owner governs effects |
| Close requested, original owner unconfirmed | Historical generation inspect/observe, stored artifact query, explicit original-owner close observation | Binding and original Session reference remain; no model execution |
| Original owner close confirmed, provider cleanup unreturned | Same historical observations | Cached owner close is not invoked again; unreturned provider cleanup is never implicitly retried |
| Owner and provider cleanup both confirmed | Historical completed-response replay | Binding is detached and cleared; provider pointer is cleared |
| Completed cleanup but final response persistence failed | Original pending record remains UNKNOWN | Same request is not dispatched again; no execution authority is reconstructed |

`Session.closed=True` fences model work as soon as close begins. It is not proof
that cleanup completed. `GenerationBinding._closing` retains the original
in-process observation path until both owner and provider completion have been
confirmed. `_detached` is set only at that final point. The endpoint's `_disabled`
flag blocks new effects but does not erase its original owner reference.

The explicit original-owner close request may inspect the same owner again while
that owner's pending calls remain unresolved. It does not replay a native
invocation or allocate a replacement owner. Once an owner close has returned a
bounded, complete receipt, the binding caches it. If provider cleanup then raises,
the code retains UNKNOWN and the original reference; it does not assume the
provider failed before performing any work.

## Existing transport

The existing serve and stdio loops continue only for this retained closing
binding, with the same process lifetime, memory and request deadlines. A new
command cannot acquire authority through that continuation. The original
Dispatcher hold still allows only historical operations and close.

Serve idle expiry while cleanup is unresolved exits with a diagnostic and a
failure status, without automatically invoking close again. Stdio EOF in that
state also returns a failure status. A hard process kill can still destroy the
live observation path; the original durable pending evidence remains UNKNOWN.
Cold recovery does not rebuild the trusted binding or a provider from its hash.

The qualification uses the actual Dispatcher and Session classes with explicit
non-model provider/executor fixtures. It checks the transport's lifecycle
predicate but does not claim to have executed a real Unix socket server, stdio
process or installed MCP integration. Those integration gates remain separate.

## Fixture boundary

The finite menu includes unresolved original-owner cleanup, exact-key replay,
closed-session historical observation, wrong-binding rejection, explicit
eventual owner-close completion, provider-close failure, no repeated provider
cleanup, and failure to persist the final close receipt. A fixture owner's later
confirmed close is a lifecycle mechanism test. It is not a positive model-quality
test, model publication, or recovery of a published model generation.

No real quality evidence, F32 snapshot bytes, HIA arithmetic, compiler file,
installed worker, production profile or production model is changed.
