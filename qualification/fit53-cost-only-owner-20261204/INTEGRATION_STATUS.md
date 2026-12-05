# HIA and Q32 owner integration: publication checkpoint

This is an independent integration branch based on HIA commit `65ece1fa3cdd329edcf8ff8449b7f3f086712ea0`. The frozen reference-owner V4 branch and draft PR388 remain unchanged at `7f346ea3f43c39f500391729feec32ac9e82dc6a`. The integration preserves the current HIA analytic terminal, selector and endpoint paths and adds the durable reference owner and two explicit Q32 objective profiles.

## Source and qualification boundaries

| Source | Evidence at this checkpoint | Remaining qualification |
| --- | --- | --- |
| Frozen V4 on `1eaaf500` | 113 focused nextest cases; 27 registered MCP calls; independent retained-wire audit; exact byte inverse and crash/cancellation controls | These facts remain historical and are not reassigned to the integrated source. |
| HIA plus reference owner, before Q32 | Source snapshot `005dae27…`; fmt, locked all-feature lib/tests check and Clippy passed on ROG. | v7 was OOM-killed at the 6 GiB limit. v8 lowered compilation/linking parallelism and then became unobservable when all existing SSH routes timed out. No test or binary result is inferred. |
| HIA plus Q32 owner in this branch | Initial 32-file overlay `b79261d8…` / 38-source identity `d5b3367d…` passed pinned formatting, independent source review and ai395 all-feature lib/tests typecheck. The follow-up snapshot `62858524…` / identity `7a9319b8…` adds one variant-scoped explanatory lint attribute and restarts the same qualification. Python assertion guards and the current REA mapping are separately checked. | Integrated Clippy, nextest, full CLI and the registered MCP matrices are not yet qualified at this publication checkpoint. The first ai395 Clippy invocation resolved an ambient stable-toolchain proxy and refused before linting. With the per-process toolchain pinned, Clippy correctly exposed a research-only Audit variant as unused in the Summary-only production owner. Both failures are retained; the only follow-up code change is a variant-scoped explanatory `dead_code` attribute. The new source reruns check, strict Clippy, nextest and CLI build under the same resource limits. |

The complete digests and source lists are under `evidence/`. The Q32 arithmetic core remains byte-identical to the separately qualified native core. Its cohort/replay file differs only by the single `NduOutput::Audit` lint attribute shown in `ROOT_CORE_VARIANT_ANNOTATION_V2.diff`; equations, branches, variants, visibility and owner admission are unchanged. The original core and failed integrated snapshots remain identifiable. A named-source digest is not a standalone proof of an arbitrary executable: final evidence must also bind the complete Git base/overlay and actual binary bytes.

The ai395 build uses a new private source and target, one Cargo job, one linker thread, and a 6 GiB memory limit. It builds the new 38-source integration; it does not restart the unknown ROG HIA-only job. Both original frozen input matrices were copied without changing model or public-schedule bytes. New model fits, optimizer calls and world draws remain zero. No live service, training process, production model pointer or trading state is changed.

## Preserved objective and ownership semantics

The raw, normalized-linear and fixed-reference-linear profiles keep their original meanings. Q32 stored-normalized and fixed-reference profiles use distinct admission names, request/intent binding and owner semantics. The old finite session accepts only its original two linear profiles; its cached replay cannot silently authorize the new Q32 contract.

The registered Q32 owner only emits native Summary output. Its value proof covers every internally closed physical-state and cumulative-cost context. Candidate bytes, source bytes, reference ownership, durable completion, exact inverse and sticky rejection are jointly required. The planned decisive control keeps a linear PASS distinct from the same candidate's 24 negative reference-NDU contexts.

The two disclosed worlds and six/ten frozen model matrices are mechanism regressions. They do not establish fresh holdout, market-law or population validity, general discounted NDU, production eligibility or complete REA operation parity. The REA ledger refresh changes only its current runtime projection; all historical tool rows and summary values are unchanged and upstream raw evidence is not reverified.
