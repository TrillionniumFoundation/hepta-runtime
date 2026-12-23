# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Public ABI constants used by the unchanged integer reference, without private inputs."""
SCHEMA = "hepta.w3a.saved-output-necessary-gate.v412"
ENTRY = "w3a_saved_output_transaction_v1"
N = 9988
A_START, A_END = 6912, 9984
SOURCE_BYTES, OUTPUT_BYTES, WORKSPACE_BYTES = 28800, 30220, 9988
FIT_START, FIT_STRIDE, GUARD_START, GUARD_STRIDE = 20032, 84, 22720, 152
QUALITY_START = 30092
HEADER = (int.from_bytes(b"QS01", "little"), 1, 32, 40, 7, 2, 84, 152, 20032, 22720, 28800, 1, 0)
Q_FIELDS = ("magic", "version", "subset_pass", "baseline_correct", "candidate_correct", "fit_gain",
            "guard_equal", "first_guard_flat", "first_guard_row", "first_guard_channel", "first_guard_word",
            "first_guard_baseline_bits", "first_guard_candidate_bits", "finite_F32_words_checked",
            "guard_word_pairs_compared", "full_quality_established")
