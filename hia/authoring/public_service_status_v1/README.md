# Public service-status integration

This is an independent extension of the public HIA Worker graph. It retains the
previous public frontend, the eleven HIA selectors, the installed configuration
owner, the original SSH capture future, the original JSON Value/error owners and
their existing source/image checks. Its own implementation and physical
relocation are explicit inputs with complete inverse proofs.

## Dispatch and ownership

| Domain | Assignment |
| --- | --- |
| Public selector | 40, `service_status` |
| Global 120 | HIA service gateway |
| Global 121 | Owned SSH request, using the retained complete SSH actor ELF |
| Global 122 | HIA typed `host` and `services` projection |
| Global 123 | HIA fixed SSH argv and closed service request packet |
| Global 124 | Fixed helper-image bundle |
| Global 125 | HIA pretty formatting after the original Value owner |
| Globals 126–127 | Zero, reserved |
| Existing children | 11 configuration query 13; 77 transport result; 10 Value; 81 JSON diagnostic; 79 fixed bootstrap |

The gateway checks the configured host before the original service-count and
unit-name business rules. It does not require execute, write, PTY or filesystem
path authority for this read query. Its SSH deadline is 20 seconds, while the
remote native helper retains the original 3-second per-query and 15-second
aggregate deadlines.

The pair owns high bitmap bits 56 and 57. It uses its own pending-node records,
process hub and request context. Cancellation uses the retained owned future and
its original domain return, followed by the existing frontend cancellation
handling. No completion is synthesized merely because the request is pending.

## Required physical relocation

The previous descriptor table starts at engine byte 8192. Continuation records
start at byte 512 and occupy 64 bytes per global slot. Slot 120 would overlap that
table. `author_integration.py` therefore changes the slot count to 128, moves the
descriptor table to 16384, uses a 32768-byte engine, and places the high ownership
bitmaps at 24576 and 24584. The service hub reference is at 24592.

The process hub is at byte 1248. Pending-node service fields occupy
2944–3255, below the retained effect-fence/Scope records at 3584. The HIA Worker
records at 2608–2919 remain disjoint. The author asserts these spans and the
descriptor/continuation separation before producing assembly.

Both `runtime_grow_target` labels remain coincident; added dispatch executes
after both labels. Service wait kind 6 is admitted at all four existing
Scope/fence detach and restore edges, because a read-only service observation
does not own those local filesystem effects.

## Authoring and construction

`author_policies.py` produces typed parameters, fixed wire encoding and pretty
formatting. `author_gateway.py` retains the existing complete continuation and
arena implementation. `author_frontend.py` first reproduces the frozen HIA
frontend, then changes exactly four functions and reconstructs the entire prior
source by inverse AST projection.

`author_async.py` derives separate syscall boundaries without editing the
existing health or read owners. `author_integration.py` appends them to the
source-bound HIA Worker prefix and proves complete recovery of that prefix.
`author_build.py` extends the strict public construction and proves recovery of
the previous build driver. Existing complete source checks, native image
identity checks and fresh native linker/packer execution remain in place.

The development constructor has 157 physical images: the prior 148, four HIA
Worker additions, four additional service policies, and the fixed service helper
bundle. The frontend is replaced by its separately derived service frontend.
The complete retained public source registry is not rewritten by these authors.
Production registry/current-graph and historical projection updates must admit
this exact reviewed tuple; arbitrary new `native` files must remain rejected.

## Qualification boundary

The five public HIA policies were compiled with the unchanged fixed B3. The
native policy qualification executes 69 cases, including actual helper execution
through the complete retained gateway continuation, typed error rules,
configuration-before-unit admission, exact fixed SSH encoding and exact pretty
output. These policy checks do not alone establish a public SSH route.

`qualify_public.py` exercises the actual packed MCP executable through a private
real SSH listener, compares original helper output to public text, overlaps the
service and existing health futures, and observes a real native helper before
closing the public connection to verify cancellation and reap. Its fixture uses
a private mount namespace and the original non-root UID, and verifies that the
account SSH configuration is unchanged. The result remains `HOLD` until all
actual observations and cleanup succeed.

The helper bundle currently contains the qualified Linux x86-64 executable.
The Darwin entry is empty and `darwin_qualified` remains false. A Linux result is
not evidence of macOS service observation compatibility, whole-runtime closure,
whole-cold qualification, installation or production activation.
