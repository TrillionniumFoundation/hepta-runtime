"""Mathematical unit tests for Proposition 1 and Corollary 1 of CCF."""

from __future__ import annotations

import torch

from ccf_lora import compute_ccf_filter


def _make_covariances(d: int = 48, seed: int = 0) -> tuple[torch.Tensor, torch.Tensor]:
    g = torch.Generator().manual_seed(seed)
    xc = torch.randn((200, d), generator=g, dtype=torch.float64) * 0.2
    xc[:, :10] *= 4.0
    xg = torch.randn((200, d), generator=g, dtype=torch.float64) * 0.2
    xg[:, 6:20] *= 4.0
    sc = (xc.T @ xc) / torch.trace(xc.T @ xc)
    sg = (xg.T @ xg) / torch.trace(xg.T @ xg)
    return sc, sg


def test_identity_at_mu_zero() -> None:
    sc, sg = _make_covariances(d=32, seed=1)
    a = torch.randn((8, 32), dtype=torch.float32)
    a0 = compute_ccf_filter(a, sc, sg, mu=0.0)
    assert torch.allclose(a0, a, atol=1e-7)
    assert a0.dtype == a.dtype


def test_variational_optimality_and_beats_wiseft() -> None:
    sc, sg = _make_covariances(d=48, seed=2)
    g = torch.Generator().manual_seed(3)
    a = torch.randn((8, 48), generator=g, dtype=torch.float64)
    mu = 4.0
    eps_rel = 0.1
    d = sc.shape[0]
    eps = eps_rel * float(torch.trace(sc).item()) / d
    eye = torch.eye(d, dtype=torch.float64)

    a_prime = compute_ccf_filter(a, sc, sg, mu=mu, eps_rel=eps_rel)

    # First-order optimality: (A' - A)(S_c + eps I) + mu A' S_g = 0
    grad = (a_prime - a) @ (sc + eps * eye) + mu * (a_prime @ sg)
    assert float(torch.max(torch.abs(grad)).item()) < 1e-11

    # Strictly beats every uniform WiSE-FT interpolation alpha * A
    def objective(w: torch.Tensor) -> float:
        diff = w - a
        term_c = float(torch.sum((diff @ (sc + eps * eye)) * diff).item())
        term_g = float(torch.sum((w @ sg) * w).item())
        return term_c + mu * term_g

    ccf_val = objective(a_prime)
    for alpha in (0.0, 0.25, 0.5, 0.75, 0.875, 1.0):
        assert ccf_val < objective(alpha * a) - 1e-6


def test_monotone_forgetting_risk() -> None:
    sc, sg = _make_covariances(d=48, seed=4)
    g = torch.Generator().manual_seed(5)
    a = torch.randn((8, 48), generator=g, dtype=torch.float64)

    prev_risk = float("inf")
    for mu in (0.0, 0.25, 1.0, 4.0, 16.0):
        a_m = compute_ccf_filter(a, sc, sg, mu=mu)
        risk = float(torch.sum((a_m @ sg) * a_m).item())
        assert risk < prev_risk
        prev_risk = risk


def test_corollary1_full_layer_b_invariance() -> None:
    """Verify Corollary 1: unconstrained optimal DeltaW' = s B A' has identical B."""
    sc, sg = _make_covariances(d=32, seed=6)
    g = torch.Generator().manual_seed(7)
    d, r, m = 32, 6, 40
    a = torch.randn((r, d), generator=g, dtype=torch.float64)
    b = torch.randn((m, r), generator=g, dtype=torch.float64)
    mu = 2.0
    eps_rel = 0.1
    eps = eps_rel * float(torch.trace(sc).item()) / d
    eye = torch.eye(d, dtype=torch.float64)

    a_prime = compute_ccf_filter(a, sc, sg, mu=mu, eps_rel=eps_rel)
    dw_ccf = b @ a_prime

    # Unconstrained full-matrix minimizer over all R^{m x d}:
    # DeltaW' = (B A) (S_c + eps I) (mu S_g + S_c + eps I)^{-1}
    dw_full = torch.linalg.solve(mu * sg + sc + eps * eye, (sc + eps * eye) @ (b @ a).T).T
    assert torch.allclose(dw_ccf, dw_full, atol=1e-11)
