# Original Runtime 2de cold-build failure

The original current-installed CI run 47086243697, job 144182957379, remains failed. This evidence reads its original artifact 15710055625 without executing the product again.

## Observed boundary

| Original stage | Outer subprocess elapsed | Native owner work | Cleanup | Result |
| --- | ---: | ---: | ---: | --- |
| Bootstrap/toolchain | 154.245133286 s | 108.200913272 s | 0.010383337 s | Completed, exit 0 |
| Cold qualification | 199.007342734 s | 180.007372102 s | 0.027249301 s | Original 180-second deadline observed |

The complete native cold receipt has status 2 and deadline_exceeded=1. Final scan empty, ECHILD and leader reaped are all true; cleanup timeout and remaining descendants are zero. Both outer HIASBR01 receipts have complete, durable and reaped fields set, and stop_reason=0. The native distribution observer returned 74 after 362.608888746 seconds; its outer 756-second timeout was not reached.

The 128-byte bootstrap stdout is HIATBOK1, a successful seven-stage build receipt with 1,882 source inputs and 47 installed products. It is decoded separately from the 128-byte HIASBR01 process receipts. The exact D6 writers, full original receipt bytes, actual request-parent relationships, header budgets, process rows and event records are checked by the included decoder.

## Complete selected evidence

The archive contains 39 members / 6365504 logical bytes. Its complete ZIP inventory, CRCs, member bytes and original filesystem stability were checked. The archive is 723245 bytes, SHA-256 df55e99995580308ca17fcf107511c3cf5fe565eadda137f6915e57e50986a10, Git blob 47dbf9dc09a107e5946f5be58583c3081ddc3b17.

Included records comprise the original complete ZIP directory, acceptance report, seven selected failure records, eight native receipt/stream records, the complete 5,184,233-byte execution trace, exact retrieval readers, exact D6 writer sources, the independent decoder and its report. The trace contains 49,298 lines and 23,924 execveat observations. This does not establish a CPU hotspot or prove that the separate selfhost line-scanning candidate resolves the whole cold deadline.

Each selected artifact range was checked against its exact HTTP Content-Range. Each selected original member was checked against the original ZIP local filename, decompression EOF, full length and CRC. The complete 225,656,251-byte Actions artifact was not independently downloaded and SHA-256 verified; this selected archive makes no such claim. Earlier transfer attempts are not all duplicated here. INDEX.json declares the complete selected-record scope.

## Source and qualification scope

Runtime source: 2de659c36f5e2fdec6713fe14f32c2ce2037286f.
Hepta source: c981ee2e9a51406803735c230177321c5cdf59b4.

No deadline, case, source pin or failed original report was changed. No product rerun, new business request, model request or common-candidate promotion occurred. The original full CI outcome stays failure. A later candidate must pass its own unchanged native cold gate and common installation.
