# Public component compiler custody

The shared `public_current_build_custody.py` adapter preserves the actual current
compiler and producer records for public component builders. It requires its own
complete source bytes in the selected Runtime binding and the actual
`CurrentPublicCompiler` type for v2 operations.

`compiler_fields(build)` retains the original single-image field for v1. For v2
it reads the actual bootstrap descriptor and complete custody file, checks the
admitted source domain and owner identity, and returns the descriptor, custody
digest, and mode. `check_compiler_fields(build, report)` repeats this check and
rejects mixed v1/v2 ownership fields.

`admit_member(build, manifest)` is an explicit v2 operation. Its return value has
`metadata`, `build_receipt`, `custody`, and `input_paths` attributes. It first runs
the original current-member admission and then checks the registered projection
record, original native manifest, and original producer build receipt. The
returned build path names the original producer's `build.json`. Public capacity
projections deliberately live outside that immutable directory and do not gain a
copied or fabricated build receipt. The original source/image ownership and all
producer record references remain available to component readback.

The 12 controls in `tests/test_hia_current_build_custody.py` exercise real
projection/admission methods with explicitly synthetic producer fixtures. They
check changed physical records, owner substitution, mixed compiler fields, an
unbound adapter, and false execution/replacement claims. Complete logs and source
pins are under `authoring/current_build_custody_api/`. They grant no compiler,
native target, full public graph, or production qualification. Integrating the
individual component builders and the full source-binding successor remains a
separate change.
