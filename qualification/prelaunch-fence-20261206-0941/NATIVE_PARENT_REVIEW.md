# Parent source review: native completion and producer qualification

## Scope and composition

The parent research agent independently reviewed the v2 producer diffs for
jobs.rs, ssh.rs and native_observation_wire.rs and the three added producer
qualification tests. The native completion integration remains in the same
candidate composition. This review does not mean Cargo gates ran, production
deployment was authorized, or an historical unknown job was cancelled.

Parent feedback identified a concrete flaw in the first owner-only candidate:
a current cancellation helper cannot certify arbitrary unmarked legacy START
producers merely because one main-pinned historical START passed race fixtures.
That limitation has been enforced in code, not only documented.

## Accepted producer invariants

- New non-jobctl pending records persist both the supported protocol and the
  SHA256 of the entire injected START template, including its directory and
  fence helpers, before publication/submission.
- The actual code selected for launch is rehashed and compared with that same
  original record before invoking transport.
- No historical record is upgraded or backfilled. Missing/unknown producer
  protocol or template digest selects the original bound-request STATUS/CANCEL
  code. Request absence yields no certificate and creates no prelaunch fence.
- Pooled status selects distinct fixed legacy/qualified command caches from
  original record qualification. Raw tool arguments cannot select the flag.
- ACK acceptance and native prelaunch proof both require the qualified original
  producer in addition to original job/directory/unit/full-request binding.
- Existing non-jobctl/operator records never gain automatic START retry. The
  existing isolated jobctl policy remains separate and unchanged.

The final test-only addition asserts refusal of operator reconciliation across
pending, launch_failed, launch_unknown and launched for every unqualified
producer case. The existing read-only native observer has no launch callback.

## Other integration boundaries retained

The real-process terminal decoder is byte-identical: actual exit_code,
launch_nonce, durable complete stream publication, and final re-observation
are still mandatory for NativeTerminalOutput. No-submission cancellation has
its own opaque NativePrelaunchCancellation, represented through
NativeRequestCompletion and typed cancellation acknowledgements.
HIA/REA consume the separate variant without manufacturing domain success,
process exits, output or scratch-cleanup proof. No catalog or workflow changes
are included.

All seven embedded Python helper constants remain byte-identical to the
previous protocol-level race fixture inputs. Those 21 helper tests remain
recorded evidence for their exact helper composition, not for arbitrary
deployed producers. The new Rust tests are source-reviewed and formatting
passed; they await their actual exact-head CI execution.

## Authorization and remaining gates

Parent authorized the normal research-branch commit and one unchanged
workflow_dispatch for the final head. An older queued run may be cancelled
after the new run is successfully created to avoid duplicate builds.
No live runtime deployment, credential change, arbitrary PID signalling,
original-job replay, or receipt edit was authorized or performed.

Original unknown jobs remain unknown:
1a24e309bf9-e37d-15aac, 1a24e2dcf95-e37d-15a86,
1a24e612084-e37d-15e48.
