# HIA line-ID rendering, bounded native source candidate

A complete bounded implementation of the computational line-ID string path from
the exact original Runtime Rust `src/utils/line_hash.rs`. It combines the
already tested v9 word hash and decimal/hex character formatter; the nine
canonical helper bodies are checked equal. It accepts caller-provided valid
input/output allocations of up to the stock 1 MiB wrapper extent, returns the
rendered ASCII size (4–23), and returns 0 without output stores on insufficient
capacity. This is a caller-buffer alternative to allocating the original Rust
String; it is not a change to the existing Rust call sites or file editor.

Actual direct x86-64 execution: 5,071 original Rust references, 20,284 HIA
machine calls, 10,142 exact outputs, 10,142 insufficient-output cases with
unchanged output, all input unchanged, and 10,142 exact output prefix/tail
checks. Maximum input 1 MiB. Seven source-level loop obligations are UNSAT;
the existing helper proofs are separate. Whole binary refinement, all caller
allocations and cross-platform behavior are not proven. No installed route,
file edit or production activation.

Replay from the repo root (with Z3 available, a Hepta checkout and Rust 1.95):

    python -B experiments/hia-line-id-render-source-candidate-20261224/verify_line_id_render.py HEPTA . experiments/hia-line-id-render-source-candidate-20261224/line_id_render.hepta experiments/hia-line-hash-readonly-source-candidate-20261224/optimization/line_hash_word_u64_v9.hepta experiments/hia-line-id-format-source-candidate-20261224/line_id_format_scalar.hepta RUSTC NEW_OUTPUT_DIR

The verifier compiles the exact old Rust functions and emits and links the
HIA native object; it does not substitute a Python computation for native calls.
