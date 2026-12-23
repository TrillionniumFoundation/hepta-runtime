"""Standalone reproducible verification of Section 5 Baseline Forensics.

Demonstrates on synthetic controlled setups (CPU, < 2 s):
    1. Why DG-Hard is degenerate on low-rank LoRA deltas merged in BF16.
    2. Why published Safe LoRA (`V V^T / ||V||_F`) is not scale-invariant,
       unlike spectral normalization (`V V^T / ||V||_2^2`).
    3. Why OGE/FoLoRA's `diag(s) V^T` is not scale-matched to AdamW, and how
       the contractive gate `G = C_p V diag(s) V^T` matches CCF at `s_min = 0`.
"""

from __future__ import annotations

import math

import torch


def _simulate_bf16(x: torch.Tensor) -> torch.Tensor:
    return x.to(torch.bfloat16).to(torch.float64)


def gavish_donoho_omega(beta: float) -> float:
    """Polynomial approximation of the Gavish-Donoho optimal hard-threshold constant."""
    return 0.56 * beta**3 - 0.95 * beta**2 + 1.82 * beta + 1.43


def check_dghard_lora_degeneracy(dim: int = 512, rank: int = 32, seed: int = 5) -> dict[str, float]:
    g = torch.Generator().manual_seed(seed)
    w0 = _simulate_bf16(torch.randn((dim, dim), generator=g))
    a = torch.randn((rank, dim), generator=g, dtype=torch.float64) * 0.05
    b = torch.randn((dim, rank), generator=g, dtype=torch.float64) * 0.05
    w_sft = _simulate_bf16(w0 + b @ a)
    delta = w_sft - w0

    u, s, vh = torch.linalg.svd(delta, full_matrices=False)
    tau = gavish_donoho_omega(1.0) * float(torch.median(s).item())
    keep = s > tau
    d_denoised = (u[:, keep] * s[keep]) @ vh[keep, :]
    lora_exact = b @ a
    rel_diff = float(torch.linalg.norm(d_denoised - lora_exact) / torch.linalg.norm(lora_exact))
    return {
        "kept_singular_values": float(int(keep.sum().item())),
        "median_sv": float(torch.median(s).item()),
        "rel_diff_to_untouched_lora": rel_diff,
    }


def check_safelora_scale_invariance(dim: int = 128, rank: int = 16, seed: int = 6) -> dict[str, float]:
    g = torch.Generator().manual_seed(seed)
    v = torch.randn((dim, dim), generator=g, dtype=torch.float64) * 0.3
    b = torch.randn((dim, rank), generator=g, dtype=torch.float64)

    def paper_proj(vm: torch.Tensor) -> torch.Tensor:
        return vm @ (vm.T @ b) / torch.linalg.norm(vm, ord="fro")

    def spectral_proj(vm: torch.Tensor) -> torch.Tensor:
        smax = torch.linalg.norm(vm, ord=2)
        return vm @ (vm.T @ b) / (smax * smax)

    r1 = float(torch.linalg.norm(paper_proj(v)) / torch.linalg.norm(b))
    r2 = float(torch.linalg.norm(paper_proj(2.0 * v)) / torch.linalg.norm(b))
    s1 = float(torch.linalg.norm(spectral_proj(v)) / torch.linalg.norm(b))
    s2 = float(torch.linalg.norm(spectral_proj(2.0 * v)) / torch.linalg.norm(b))
    return {
        "paper_ratio_1x": r1,
        "paper_ratio_2x": r2,
        "spectral_ratio_1x": s1,
        "spectral_ratio_2x": s2,
    }


def check_oge_scale_matched_gate(dim: int = 64, lam: float = 4.0, seed: int = 3) -> dict[str, float]:
    g = torch.Generator().manual_seed(seed)
    xc = torch.randn((200, dim), generator=g, dtype=torch.float64) * 0.2
    xc[:, :12] *= 4.0
    xg = torch.randn((200, dim), generator=g, dtype=torch.float64) * 0.2
    xg[:, 8:24] *= 4.0

    eye = torch.eye(dim, dtype=torch.float64)
    ct = (xc.T @ xc) / xc.shape[0] + 0.01 * eye
    cp = (xg.T @ xg) / xg.shape[0] + 0.01 * eye

    chol = torch.linalg.cholesky(0.5 * (cp + cp.T))
    linv = torch.linalg.solve_triangular(chol, eye, upper=False)
    gam, r_mat = torch.linalg.eigh(linv @ ct @ linv.T)
    v_mat = linv.T @ r_mat

    # Identity at lambda = 0
    s_one = torch.ones_like(gam)
    m_old_id = s_one[:, None] * v_mat.T
    g_fix_id = chol @ (r_mat * s_one[None, :]) @ r_mat.T @ linv

    # Exact algebraic match with CCF at s_min = 0
    s_ccf = gam / (gam + lam)
    g_ccf = chol @ (r_mat * s_ccf[None, :]) @ r_mat.T @ linv
    ccf_op = torch.linalg.solve(ct + lam * cp, ct).T

    return {
        "old_id_max_err": float(torch.max(torch.abs(m_old_id - eye)).item()),
        "fixed_id_max_err": float(torch.max(torch.abs(g_fix_id - eye)).item()),
        "rayleigh_vs_ccf_max_err": float(torch.max(torch.abs(g_ccf - ccf_op)).item()),
    }


def main() -> None:
    dg = check_dghard_lora_degeneracy()
    sl = check_safelora_scale_invariance()
    og = check_oge_scale_matched_gate()
    print("[1] DG-Hard LoRA degeneracy:", dg)
    print("[2] Safe LoRA normalization:", sl)
    print("[3] OGE scale-matched gate:", og)
    assert dg["kept_singular_values"] == 32.0
    assert math.isclose(sl["paper_ratio_2x"], 2.0 * sl["paper_ratio_1x"], rel_tol=1e-9)
    assert math.isclose(sl["spectral_ratio_1x"], sl["spectral_ratio_2x"], rel_tol=1e-9)
    assert og["fixed_id_max_err"] < 1e-12
    assert og["rayleigh_vs_ccf_max_err"] < 1e-12
    print("All Section 5 forensics checks passed.")


if __name__ == "__main__":
    main()
