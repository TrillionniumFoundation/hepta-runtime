# Private original result JSON: native range + SHA + renderer

This remains an unregistered experiment. The exact original Runtime must
authenticate the retained payload and owner before any future integration.
The test uses synthetic byte fixtures only, never real retained results,
credentials, or ledger data.

Pinned Runtime original 2d84281bc9b7a2502088af9a1cb6c424b96a69c3.
Pinned Hepta assembler 94929879cc198ea2be2e011944dfa471cdd30a37.
The historical B2 compiler image identity is explicit in the preceding
slice receipt, not a new cold-qualified or installed authority.

Three real native images are called by the independent test harness:
the previous range/base64 component, stock HIA SHA-256 over the **whole**
synthetic payload, and this canonical JSON renderer. Both Direct and
historical B2 execute all three components. The renderer takes the private
slice frame and a separate 97-byte metadata span (64 lowercase hexadecimal
operation ID, one kind byte, 32 binary digest bytes). Kind 0 is native_result
and kind 1 is native_error. It checks the frame size and range relation,
EOF, original full 1 MiB / page 16 KiB limits, canonical base64 alphabet,
padding and unused tail bits, ID grammar, and full output length before
writing. Scratch metadata remains unchanged. The private output is compact
canonical JSON bytes; status codes are local to the experiment.

The original Rust oracle copies the exact public result projection statements
after authentication, including original limit/range/base64/SHA-256, sorted
serde JSON and actual original rmcp SDK wire-size gate. The synthetic byte
fixtures are intentionally a primitive boundary test, not a claim that every
arbitrary fixture would be accepted as the original authenticated serialized
UTF-8 SDK payload. Original Rust output and complete digest must match every
actual HIA pipeline output byte for byte.

742 original rows, including 12 original range/limit refusals. Per backend:
89 native SHA calls, 742 native slice calls, 1460 positive JSON calls, 730
short atomic refusals and 2574 invalid atomic refusals. Full original SDK
wire sizes observed 558..22425 bytes. The actual output wire is not sent
to a Runtime client. Exact-fit, extra capacity and one-byte short cases,
atomic malformed frame/ID/padding/kind controls and full input/scratch
canaries are checked. All 1,048,577 allowed decimal values are separately
enumerated for the integer reciprocal; independent Z3 checks six source
arithmetic obligations and two SAT mutants.

Build oracle.rs with Rust 1.95.0 and original Runtime anyhow, serde_json
1.0.151, rmcp 3.9.0 and sha2 from the locked stock target feature set. Run
generate.py then qualify.py with the pinned source and prior verified slice
images arranged as in the scripts. Run prove.py with the independently
installed Z3 solver. The harness owns every allocated span; the component
does not establish pointer provenance, authenticity, actual asynchronous
owner state, full-machine refinement, installed release or delivery.
