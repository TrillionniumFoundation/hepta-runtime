# Native HIA ranged and smart display planner

Ports the numeric decisions from the original Runtime `format_content_with_line_numbers`
(ranged case) and `format_extracted_content_smart`. The eight pure HIA exports
have all-bit-pattern source-equation checks; this is not a proof of native
machine instruction refinement. The candidate retains the exact original
range semantics, including signed-end to unsigned cast and the peculiar
empty-internal-range behavior. Smart nonempty zero-budget is an explicit
refusal rather than reproducing the original subtraction overflow.

Actual direct native execution: 17,140 planner calls, 45,504 prior native
display-line calls, 4,249 full byte-equal original Rust window strings, and
36 explicit invalid-zero-budget refusals. Marker/error prose is composed by
the test harness, not native HIA; no actual file edit or installed Runtime
route. Exact original Rust code was compiled with overflow checking. An
isolated reference executable confirms the original zero-budget subtraction
panic, while empty-zero and one-budget cases behave normally.

Replay after reproducing the exact previous native display.so from
`hia-display-render-line-source-candidate-20261224` (SHA pinned):

    python -B experiments/hia-display-window-source-candidate-20261224/verify_display_window.py HEPTA . experiments/hia-display-window-source-candidate-20261224/display_window_scalar.hepta DISPLAY_SO RUSTC NEW_OUTPUT_DIR

No Rust production path is switched. String allocation, marker rendering,
full input list conversion, and broader Runtime deployment remain separate.
