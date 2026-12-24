# Native HIA display-line source candidate

Complete `N:hh|content` output of the exact original Runtime `render_line`
(in `src/utils/truncation.rs`), composed with the earlier native line-ID
renderer. Ten canonical helper bodies are equal to the previous candidate.
Explicit caller-provided valid distinct buffers within the unchanged 1 MiB
foreign-wrapper extent. Insufficient space returns zero with no output
changes. Rust's allocating implementation is not limited to this extent,
so this is a bounded alternative, not a drop-in replacement for every call
site.

Actual machine execution: 5,073 original Rust reference calls, 20,287 native
HIA calls, 10,141 exact outputs and 10,146 insufficient-capacity no-write
outcomes, with unchanged input in every row. UTF-8, embedded NUL/newlines,
literal delimiters, full uint64 positions and 1 MiB input are exercised;
1 MiB output boundary and too-large output are explicitly distinguished.
Eleven source arithmetic/range obligations were UNSAT, with the exact
prior helper bodies checked separately. Whole-machine refinement and
other targets are not proven; production file and installed routes
remain unchanged.

Replay using Python with Z3, Hepta source and Rust 1.95:

    python -B experiments/hia-display-render-line-source-candidate-20261224/verify_display_render_line.py HEPTA . experiments/hia-display-render-line-source-candidate-20261224/display_render_line.hepta experiments/hia-line-id-render-source-candidate-20261224/line_id_render.hepta RUSTC NEW_OUTPUT_DIR
