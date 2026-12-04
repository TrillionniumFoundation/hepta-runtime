# Public configuration borrowing

The public native builder now consumes the configuration that the installed
configuration owner already captured. It no longer copies that entire file
through the gateway and into the fixed 192 MiB persistent service hub.

This change is qualified for the existing service configuration domain. It
does not expand the service's separate 8 MiB raw-configuration limit, qualify
an installed Worker business campaign, activate the Host or Process routes, or
establish qualification of all 136 Runtime tools.

## Ownership and byte protocol

The retained configuration owner keeps its original file capture and both
controller lock leases. Its lock words are opaque registry tokens, distinct
from kernel file descriptors.

Original operations 0 through 18 have complete source inverses and retain their
original byte behavior. Operation 17 still returns its entire copied raw
configuration. New operation 19 returns an 80-byte frame:

| Offset | Meaning |
| --- | --- |
| 0–31 | Original HRCFGM01 success header, payload length 48 |
| 32 | HRCFBS01 |
| 40 | Descriptor version 1 |
| 48 | Complete captured configuration length |
| 56, 64 | Original owner and legacy registry tokens |
| 72 | Raw capture offset within the original installed workspace |

No address is published through the public tool protocol. The private gateway
passes the descriptor, original canonical state path, and original complete
tool request to the persistent hub. Its version 3 request has a 96-byte
HRLYHQ01 header. The original HRLYRQ01 arguments/capabilities/name frame is
unchanged, and the complete raw configuration is absent from that request.

The mechanical snapshot helper first resolves the exact token pair through
the retained installed-control registry. It then checks the original capture
flag, workspace geometry, power-of-two allocation quantum, complete captured
extent and overflow boundaries. It returns a private borrowed pointer only
after those checks.

Hub action 9 copies at most 65,536 bytes into one fixed private staging span.
Every chunk resolves the same installed control and token pair again, and
compares the live descriptors, pointer, length and offset with the original
borrow. Reserved action words must remain zero. Arbitrary caller addresses or
destinations are not admitted.

The HIA hub owns the copy progression, complete sealed-memfd write and
streaming SHA-256 verification. It retains the original 192 MiB state budget.
The previous direct-descriptor and copied-token profiles remain present and
keep their complete source inverses. Neither the hub nor the snapshot helper
closes or unlocks the parent's leases.

## Complete construction and qualification

The source inventory is native/public_hia_borrowed_sources.json. Its 140
successor inputs are checked in addition to the complete previous public
inventory and original 1,539-source reader. The original reader and all
original test bodies remain unchanged. The successor builder explicitly
selects the previously qualified 20-field Host configuration leaves and
retains their complete 33-input authority.

The actual integrated construction freshly built the 61-image native service,
the complete certificate worker/port, and the public graph's 153 declared HIA
members. The graph retains 109 private slots, 159 distinct physical images,
the original compiler budgets, native packing, source checks and segment
permission checks.

The following executions reached terminal success on that same source
inventory. Complete source identities matched before and after construction
and qualification.

| Gate | Executed domain |
| --- | --- |
| Original configuration physical gates | Unchanged original run and lease controls |
| Original configuration query domain | 7 actual owner processes, all 260 queries |
| New borrowed-configuration domain | 4 actual owner processes, 116 queries including 87 malformed frames |
| Original mechanical hub domain | All 64 cases and 158 native boundary calls |
| New snapshot/action mechanics | 91 cases and 117 native boundary calls, complete state/buffer comparisons |
| Original actual service lifecycle | All 25 request/cancellation/successor/EOF cases |
| New hub profile 3 lifecycle | The same 25 cases with each of 0, 65,537 and 7,340,049 bytes of padding |
| Original gateway domain | All 132 growth and 22 identity controls |
| New gateway continuations | 68 complete request, malformed-descriptor and cancellation controls |
| Public stdio | All original 23 cases |
| Public original-wire comparison | All original 54 cases |
| Public certificate | Original 746-case domain: 708 actual public calls and 38 retained upstream refusals, plus pending EOF |
| Large captured configuration in the public graph | The entire original 23-case stdio gate using an actual 7,341,422-byte configuration |

The service tests use an explicitly unavailable Worker fixture. They qualify
native public framing, typed errors, persistent ownership, cancellation,
subsequent requests and actual cleanup; they do not substitute for successful
installed Worker operations. Certificate business results are independently
compared against their complete original SDK provider.

The new action mechanics additionally use adversarial private control fixtures.
Their complete 192 MiB state comparisons establish the mechanical boundary;
the separate installed-control and public-stdio tests establish actual
integration.

Precise report and source digests are recorded in
docs/qualification/public_configuration_borrow_v1.json. Earlier observer
failures remain in the external qualification records: one assumed that a
read-only query would resize captured storage; another omitted the original
child-output redelivery protocol. The corrected observers preserve the
original product behavior and original case domains.

## Reproduction

The normal construction entry is scripts/public_hia_borrowed_build.py. It
takes the same closed compiler, Bellman, service and certificate inputs as
the retained public builder. The service and certificate constructors must
complete normally and pass their complete source-bound receipts before
public linking.

tests/hia_native/public_hia_borrowed_stdio_retained.py selects --gate stdio,
--gate wire, or --gate certificate. It verifies the whole original test
module, makes one declared builder-import substitution, recovers the exact
original bytes, then executes every original case and assertion. The original
modules remain independently callable.

The new configuration, gateway, mechanical and process controls are separate
public_hia_borrowed_* modules. Their exact original inverses and explicit
new-profile scopes are recorded alongside the generated HIA sources.

Host audit and Process pure-component packages are retained separately in this
checkpoint. Their existing component qualification does not enable their
unfinished effect handlers in this public graph.
