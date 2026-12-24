# Unified Runtime HIA text-display computational core

Composes all 23 canonical function bodies from the independently verified
display-line, strict/clamped line-index and ranged/smart display planner
source candidates into a single v9 HIA module, without changing any body.
The module includes hash, line IDs, complete bounded display-line output,
numeric line-index resolution and ranged/smart planner. It is intentionally
a finite experimental source module rather than a production Runtime
route or rewrite of all file tools.

Stock direct object construction actually emitted Linux x86-64 and
AArch64 ELF; only x86-64 execution occurred. The same x64 linked module
ran 6,144 display calls, 6,144 line-ID calls, 2,048 hash calls, 8,192 index
calls, 16,384 window-planner calls, and 4,096 insufficient-capacity
no-write outcomes. Exact stock Rust display/index references ran 2,048
and 4,096 calls, respectively, and the window planner matched 16,384
prior exact native planner calls. All original previously validated
source bodies match and no production file edits take place.

**Public contract blocker:** the unchanged assembler actually rejects a
nominal mixed export list with resource descriptors (E_HIA_TYPE).
The separate stock foreign manifest compiles this diagnostic, but its
linked module exposes 23 symbols rather than the 17 intended candidate
entries, including six internal helper symbols. No mixed public ABI or
complete export contract is claimed and the module must not be installed.
The eventual language contract should distinguish public scalar and
explicit borrowed-buffer ABI entries while keeping internal functions
private, using checked target and resource metadata; this experiment
does not change the existing checker or ABI.

Replay after running the earlier exact display, line-index and window
verifiers (their binary hashes are pinned in this verifier):

    python -B experiments/hia-runtime-display-core-unified-candidate-20261224/verify_runtime_display_core.py HEPTA experiments/hia-runtime-display-core-unified-candidate-20261224/runtime_display_core.hepta experiments/hia-display-render-line-source-candidate-20261224/display_render_line.hepta experiments/hia-line-index-scalar-source-candidate-20261224/line_index_scalar.hepta experiments/hia-display-window-source-candidate-20261224/display_window_scalar.hepta DISPLAY_REF_SO INDEX_REF_SO WINDOW_SO NEW_OUTPUT_DIR

Whole-machine ISA refinement, actual ARM64 execution and production
integration are still separate gates.
