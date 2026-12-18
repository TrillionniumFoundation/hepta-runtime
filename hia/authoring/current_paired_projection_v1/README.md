# Complete paired source projection admission

`CompilerPair.admit_inner` now binds a G3 inner image to the complete original
Runtime HIA source. It executes the three already captured word64/fill lowering
adapters from their verified bytes, recomputes both whole-document projections
and inverse checks, and compares the saved proof, `word64.hepta`,
`projected.hepta`, and the original consumer's `input.hepta` byte for byte.
It then calls the original complete `admit_bridge` and binds that admission's
source SHA to the recomputed projection. The complete physical producer
directory and all original consumer captures remain retained for final recheck.

The returned `complete_original_source_projection` uses schema
`hepta.runtime.paired-complete-source-projection-readback.v1`. Its
`whole_original_source_inverse_exact`, `consumer_input_byte_exact`,
`complete_original_document_inverse_rechecked`, and
`complete_physical_directory_retained` fields are true only after those checks.
It records all original/intermediate/final source byte counts and SHA256 values,
the actual projection receipt identity, and `new_native_calls: 0`.

This change leaves the original cold-B3 producer reader, v1 paired admission,
compiler budgets, producer sources, and existing artifacts unchanged. It adds
readback admission; it does not confer target behavior or production selection.

The retained source-only run contains 101 successful tests with zero failures,
errors, skips, expected failures, or unexpected successes. The paired suite
contains 30 tests, including five real Core v8/v9/word64/fill projection
combinations and refusals for refreshed-digest false proofs, JSON type changes,
altered original/intermediate/consumer bytes, foreign layout, source identity
drift, cached module replacements, and late producer-directory changes. Native
images in these controls remain explicitly synthetic. No compiler or target
was executed by this source-only suite.

Initial local test-harness failures (a missing synthetic base-class attribute
and two expected-error text mismatches) were corrected before the retained
strict run. They did not change the original production gates or budgets.
