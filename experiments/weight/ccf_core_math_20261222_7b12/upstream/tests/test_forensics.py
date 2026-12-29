"""Unit tests for the Section 5 baseline forensics (DG-Hard, Safe LoRA, OGE)."""

from __future__ import annotations

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments"))

from baseline_forensics import (
    check_dghard_lora_degeneracy,
    check_oge_scale_matched_gate,
    check_safelora_scale_invariance,
)


def test_dghard_degeneracy() -> None:
    res = check_dghard_lora_degeneracy()
    assert res["kept_singular_values"] == 32.0
    assert res["rel_diff_to_untouched_lora"] < 0.05


def test_safelora_normalization() -> None:
    res = check_safelora_scale_invariance()
    assert math.isclose(res["paper_ratio_2x"], 2.0 * res["paper_ratio_1x"], rel_tol=1e-9)
    assert math.isclose(res["spectral_ratio_1x"], res["spectral_ratio_2x"], rel_tol=1e-9)
    assert res["spectral_ratio_1x"] <= 1.0 + 1e-12


def test_oge_scale_matched_gate() -> None:
    res = check_oge_scale_matched_gate()
    assert res["old_id_max_err"] > 1.0
    assert res["fixed_id_max_err"] < 1e-12
    assert res["rayleigh_vs_ccf_max_err"] < 1e-12
