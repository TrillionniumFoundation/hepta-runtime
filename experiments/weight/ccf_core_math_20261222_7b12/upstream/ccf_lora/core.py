"""Core implementation of Contrastive Covariance Filtering (CCF).

Reference:
    Massoudi et al., "From Weight-Space Surgery to Contrastive Filtering:
    Post-Hoc Repair of LoRA Fine-Tuning Drift" (2026).

Algorithm summary:
    1. Detect all LoRA modules (PEFT-compatible `lora_A` / `lora_B`) automatically.
    2. Run one short discovery forward pass holding live references to each module's
       input tensor to group modules sharing an identical input tensor (e.g. Q/K/V,
       Gate/Up, SSM projections) without allocator `data_ptr()` collisions.
    3. Run one gradient-free teacher-forced forward pass over domain probes P_c and
       general-text probes P_g, accumulating trace-normalized FP64 second moments
       (S_c, S_g) on CUDA if available or on CPU (required on Apple MPS).
    4. Solve the exact closed-form filter in FP64 via Cholesky factorization:
           A' = A (S_c + eps I) (mu S_g + S_c + eps I)^{-1},   eps = 0.1 / d
       leaving B and base weights W_0 untouched (Corollary 1).
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, cast

import torch
import torch.nn as nn

from ccf_lora.probes import EncodedProbe, ProbeItem, TokenizerLike, encode_probes

logger = logging.getLogger(__name__)


class _EarlyStop(Exception):
    """Internal control-flow signal to stop a forward pass after the last hooked group."""


@dataclass(frozen=True)
class CCFConfig:
    """Configuration for Contrastive Covariance Filtering."""

    mu: float = 1.0
    w_dec: float | Literal["auto"] = "auto"
    eps_rel: float = 0.1
    max_length: int = 8192
    adapter_name: str = "default"
    memory_budget_gb: float = 16.0
    stats_device: Literal["auto", "cuda", "cpu"] = "auto"

    def __post_init__(self) -> None:
        if self.mu < 0.0:
            raise ValueError(f"mu must be >= 0, got {self.mu}")
        if self.w_dec != "auto" and not (0.0 <= float(self.w_dec) <= 1.0):
            raise ValueError(f"w_dec must be 'auto' or in [0, 1], got {self.w_dec}")
        if self.eps_rel <= 0.0:
            raise ValueError(f"eps_rel must be > 0, got {self.eps_rel}")
        if self.memory_budget_gb <= 0.0:
            raise ValueError(f"memory_budget_gb must be > 0, got {self.memory_budget_gb}")


@dataclass
class GroupStats:
    """Trace-normalized FP64 input second-moment matrices for one shared input group."""

    leader: str
    members: list[str]
    dim: int
    sc: torch.Tensor  # [d, d], float64
    sg: torch.Tensor  # [d, d], float64


@dataclass
class CCFResult:
    """Summary returned by ``repair_lora`` or ``CCFRepairer.apply``."""

    mu: float
    w_dec: float
    num_modules: int
    num_groups: int
    mean_relative_change: float
    per_module_relative_change: dict[str, float] = field(default_factory=dict)
    repaired_lora_a: dict[str, torch.Tensor] = field(default_factory=dict)


def resolve_stats_device(
    model_device: torch.device,
    stats_device: Literal["auto", "cuda", "cpu"] = "auto",
) -> torch.device:
    """Choose the FP64 accumulation/Cholesky device (CUDA when available, else CPU).

    Apple Silicon MPS does not support float64 or FP64 Cholesky, so ``auto`` falls
    back cleanly to CPU while keeping the forward pass on MPS.
    """
    if stats_device == "cpu":
        return torch.device("cpu")
    if stats_device == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError("stats_device='cuda' requested, but CUDA is not available.")
        return torch.device("cuda")
    if model_device.type == "cuda" and torch.cuda.is_available():
        return model_device
    return torch.device("cpu")


def find_lora_modules(
    model: nn.Module,
    adapter_name: str = "default",
) -> dict[str, nn.Module]:
    """Automatically detect all PEFT-compatible LoRA modules in ``model``.

    Works with ``peft.tuners.lora.LoraLayer`` and any custom module exposing
    ``lora_A[adapter_name].weight`` (2D tensor) and ``lora_B[adapter_name].weight``.
    """
    found: dict[str, nn.Module] = {}
    for name, module in model.named_modules():
        lora_a = getattr(module, "lora_A", None)
        lora_b = getattr(module, "lora_B", None)
        if (
            isinstance(lora_a, (nn.ModuleDict, Mapping))
            and isinstance(lora_b, (nn.ModuleDict, Mapping))
            and adapter_name in lora_a
            and adapter_name in lora_b
        ):
            a_mod = lora_a[adapter_name]
            weight = getattr(a_mod, "weight", None)
            if isinstance(weight, torch.Tensor) and weight.ndim == 2:
                found[name] = module
    return found


def _get_lora_a_weight(module: nn.Module, adapter_name: str) -> nn.Parameter:
    lora_a = cast(Mapping[str, nn.Module], getattr(module, "lora_A", None))
    weight = getattr(lora_a[adapter_name], "weight", None)
    return cast(nn.Parameter, weight)


def compute_ccf_filter(
    lora_a: torch.Tensor,
    sc: torch.Tensor,
    sg: torch.Tensor,
    *,
    mu: float = 1.0,
    eps_rel: float = 0.1,
) -> torch.Tensor:
    """Compute the exact closed-form CCF update for a single LoRA input factor ``A``.

    Solves in FP64:
        A' = A (S_c + eps I) (mu S_g + S_c + eps I)^{-1},   eps = eps_rel * tr(S_c) / d.

    Args:
        lora_a: Input LoRA factor ``A`` of shape ``[r, d]``.
        sc: Domain input second-moment matrix ``S_c`` of shape ``[d, d]`` (symmetric PSD).
        sg: General input second-moment matrix ``S_g`` of shape ``[d, d]`` (symmetric PSD).
        mu: Drift-suppression trade-off hyperparameter (``mu >= 0``; ``mu = 0`` is identity).
        eps_rel: Dimension-scaled ridge factor (paper default ``0.1``).

    Returns:
        Repaired LoRA input factor ``A'`` of shape ``[r, d]`` with the same dtype/device as ``lora_a``.
    """
    if mu < 0.0:
        raise ValueError(f"mu must be >= 0, got {mu}")
    if lora_a.ndim != 2:
        raise ValueError(f"Expected 2D lora_a [r, d], got shape {tuple(lora_a.shape)}")
    _, d = lora_a.shape
    if sc.shape != (d, d) or sg.shape != (d, d):
        raise ValueError(
            f"Covariance shape mismatch: lora_a={tuple(lora_a.shape)}, "
            f"sc={tuple(sc.shape)}, sg={tuple(sg.shape)}"
        )

    orig_dtype = lora_a.dtype
    orig_device = lora_a.device
    calc_device = resolve_stats_device(sc.device)

    a64 = lora_a.detach().to(device=calc_device).to(dtype=torch.float64)
    sc64 = sc.detach().to(device=calc_device).to(dtype=torch.float64)
    sg64 = sg.detach().to(device=calc_device).to(dtype=torch.float64)

    tr_sc = float(torch.trace(sc64).item())
    eps = eps_rel * (tr_sc if tr_sc > 0.0 else 1.0) / float(d)
    eye = torch.eye(d, device=calc_device, dtype=torch.float64)

    sc_reg = sc64 + eps * eye
    rhs = sc_reg @ a64.transpose(0, 1)  # [d, r]

    if mu == 0.0:
        # Exact identity up to machine precision; short-circuit to avoid rounding noise.
        return lora_a.detach().clone()

    mat = mu * sg64 + sc_reg
    mat = 0.5 * (mat + mat.transpose(0, 1))

    chol, info = torch.linalg.cholesky_ex(mat)
    if int(info.item()) == 0:
        a_prime_t = torch.cholesky_solve(rhs, chol)
    else:
        logger.warning("Cholesky factorization returned info=%d; falling back to LU solve.", int(info.item()))
        a_prime_t = torch.linalg.solve(mat, rhs)

    return a_prime_t.transpose(0, 1).to(device=orig_device, dtype=orig_dtype)


def _infer_model_device(model: nn.Module) -> torch.device:
    for param in model.parameters():
        return param.device
    return torch.device("cpu")


def _forward_model(model: nn.Module, input_ids: torch.Tensor) -> None:
    """Call ``model`` cleanly for both HuggingFace CausalLMs and plain PyTorch modules."""
    try:
        model(input_ids=input_ids, use_cache=False)
    except TypeError:
        try:
            model(input_ids=input_ids)
        except TypeError:
            model(input_ids)


class CCFRepairer:
    """Stateful collector + solver enabling multi-``mu`` sweeps from a single forward pass.

    Example:
        >>> repairer = CCFRepairer(model, tokenizer, w_dec="auto")
        >>> repairer.collect(domain_probes, general_probes)
        >>> res_1 = repairer.apply(mu=1.0, inplace=False)
        >>> res_4 = repairer.apply(mu=4.0, inplace=True)
    """

    def __init__(
        self,
        model: nn.Module,
        tokenizer: TokenizerLike | None = None,
        *,
        w_dec: float | Literal["auto"] = "auto",
        eps_rel: float = 0.1,
        max_length: int = 8192,
        adapter_name: str = "default",
        memory_budget_gb: float = 16.0,
        stats_device: Literal["auto", "cuda", "cpu"] = "auto",
        chat_template_kwargs: Mapping[str, Any] | None = None,
    ) -> None:
        self.model = model
        self.tokenizer = tokenizer
        self.config = CCFConfig(
            mu=1.0,
            w_dec=w_dec,
            eps_rel=eps_rel,
            max_length=max_length,
            adapter_name=adapter_name,
            memory_budget_gb=memory_budget_gb,
            stats_device=stats_device,
        )
        self.chat_template_kwargs = chat_template_kwargs
        self.modules = find_lora_modules(model, adapter_name=adapter_name)
        if not self.modules:
            raise ValueError(
                f"No LoRA modules found with adapter_name={adapter_name!r}. "
                "Ensure the model is a PEFT PeftModel or exposes `lora_A[adapter_name].weight`."
            )
        self._original_lora_a: dict[str, torch.Tensor] = {
            name: _get_lora_a_weight(mod, adapter_name).detach().cpu().clone()
            for name, mod in self.modules.items()
        }
        self._group_stats: list[GroupStats] = []
        self._resolved_w_dec: float | None = None

    @property
    def groups(self) -> list[list[str]]:
        """Module groups detected during ``collect``."""
        return [g.members for g in self._group_stats]

    def _discover_groups(
        self,
        sample_ids: list[int],
        model_device: torch.device,
    ) -> list[tuple[list[str], int]]:
        """Group LoRA modules sharing an identical input tensor during one forward pass.

        Holding references to every observed input tensor in ``alive_refs`` for the
        duration of the discovery pass prevents PyTorch's caching allocator from
        reusing memory across layers, making ``(id(x), dim)`` collision-free on all
        architectures (Transformers, DeltaNet/SSMs, MoEs, custom MLPs).
        """
        alive_refs: list[torch.Tensor] = []
        module_key: dict[str, tuple[int, int]] = {}
        exec_order: dict[str, int] = {}

        def _make_probe_hook(name: str) -> Any:
            def _hook(_mod: nn.Module, args: tuple[Any, ...]) -> None:
                x = args[0]
                if not isinstance(x, torch.Tensor):
                    return
                alive_refs.append(x)
                module_key[name] = (id(x), int(x.shape[-1]))
                exec_order.setdefault(name, len(exec_order))

            return _hook

        handles = [
            mod.register_forward_pre_hook(_make_probe_hook(name))
            for name, mod in self.modules.items()
        ]
        try:
            short = torch.tensor([sample_ids[:64]], dtype=torch.long, device=model_device)
            with torch.no_grad():
                _forward_model(self.model, short)
        finally:
            for h in handles:
                h.remove()
            alive_refs.clear()

        grouped: dict[tuple[int, int], list[str]] = {}
        for name in self.modules:
            if name not in module_key:
                logger.warning("LoRA module %s was not invoked during discovery; skipping.", name)
                continue
            grouped.setdefault(module_key[name], []).append(name)

        ordered: list[tuple[list[str], int]] = []
        for (_tid, dim), members in sorted(
            grouped.items(), key=lambda kv: min(exec_order[n] for n in kv[1])
        ):
            members.sort(key=lambda n: exec_order[n])
            ordered.append((members, dim))
        return ordered

    def collect(
        self,
        domain_probes: Sequence[ProbeItem],
        general_probes: Sequence[ProbeItem],
    ) -> list[GroupStats]:
        """Collect trace-normalized FP64 covariance matrices ``(S_c, S_g)`` in one pass."""
        enc_domain = encode_probes(
            domain_probes,
            self.tokenizer,
            max_length=self.config.max_length,
            chat_template_kwargs=self.chat_template_kwargs,
        )
        enc_general = encode_probes(
            general_probes,
            self.tokenizer,
            max_length=self.config.max_length,
            chat_template_kwargs=self.chat_template_kwargs,
        )

        has_decision = all(p.decision_index is not None for p in enc_domain) and all(
            p.decision_index is not None for p in enc_general
        )
        if self.config.w_dec == "auto":
            w_dec = 0.5 if has_decision else 0.0
        else:
            w_dec = float(self.config.w_dec)
            if w_dec > 0.0 and not has_decision:
                raise ValueError(
                    f"w_dec={w_dec} requires probes with prompt/response boundaries "
                    "((prompt, response) tuples, chat messages, or EncodedProbe with decision_index). "
                    "Pass w_dec=0.0 for raw text probes."
                )
        self._resolved_w_dec = w_dec

        was_training = self.model.training
        self.model.eval()
        model_device = _infer_model_device(self.model)
        stats_dev = resolve_stats_device(model_device, self.config.stats_device)

        try:
            groups = self._discover_groups(enc_domain[0].input_ids, model_device)
            if not groups:
                raise RuntimeError("No hooked LoRA modules executed during discovery forward pass.")

            # Partition groups into memory-bounded chunks (4 FP64 d x d matrices per group).
            chunks: list[list[tuple[list[str], int]]] = []
            cur_chunk: list[tuple[list[str], int]] = []
            cur_gb = 0.0
            n_mats = 4 if w_dec > 0.0 else 2
            for members, dim in groups:
                gb = n_mats * dim * dim * 8 / (1024.0**3)
                if cur_chunk and cur_gb + gb > self.config.memory_budget_gb:
                    chunks.append(cur_chunk)
                    cur_chunk, cur_gb = [], 0.0
                cur_chunk.append((members, dim))
                cur_gb += gb
            chunks.append(cur_chunk)

            tagged_probes: list[tuple[str, EncodedProbe]] = [
                ("c", p) for p in enc_domain
            ] + [("g", p) for p in enc_general]

            collected: list[GroupStats] = []
            for chunk in chunks:
                acc: dict[str, dict[str, torch.Tensor]] = {}
                for members, dim in chunk:
                    leader = members[0]
                    mats: dict[str, torch.Tensor] = {
                        "Tc": torch.zeros((dim, dim), device=stats_dev, dtype=torch.float64),
                        "Tg": torch.zeros((dim, dim), device=stats_dev, dtype=torch.float64),
                    }
                    if w_dec > 0.0:
                        mats["Dc"] = torch.zeros((dim, dim), device=stats_dev, dtype=torch.float64)
                        mats["Dg"] = torch.zeros((dim, dim), device=stats_dev, dtype=torch.float64)
                    acc[leader] = mats

                last_leader = chunk[-1][0][0]
                state: dict[str, Any] = {"cls": "c", "dec": None}

                def _make_acc_hook(
                    leader_name: str,
                    acc_map: dict[str, dict[str, torch.Tensor]] = acc,
                    cur_state: dict[str, Any] = state,
                    stop_leader: str = last_leader,
                ) -> Any:
                    def _hook(_mod: nn.Module, args: tuple[Any, ...]) -> None:
                        x_raw = args[0]
                        if not isinstance(x_raw, torch.Tensor):
                            return
                        # Move to stats_dev before casting to float64 (required on Apple MPS).
                        x2d = (
                            x_raw.detach()
                            .reshape(-1, x_raw.shape[-1])
                            .to(device=stats_dev)
                            .to(dtype=torch.float64)
                        )
                        cls_key = cast(str, cur_state["cls"])
                        mats_l = acc_map[leader_name]
                        mats_l["T" + cls_key].addmm_(x2d.transpose(0, 1), x2d)
                        if w_dec > 0.0:
                            dec_idx = cast(int, cur_state["dec"])
                            v = x2d[dec_idx]
                            mats_l["D" + cls_key].addr_(v, v)
                        if leader_name == stop_leader:
                            raise _EarlyStop

                    return _hook

                handles = [
                    self.modules[members[0]].register_forward_pre_hook(_make_acc_hook(members[0]))
                    for members, _dim in chunk
                ]
                try:
                    with torch.no_grad():
                        for cls_key, probe in tagged_probes:
                            state["cls"] = cls_key
                            state["dec"] = probe.decision_index
                            inp = torch.tensor([probe.input_ids], dtype=torch.long, device=model_device)
                            with contextlib.suppress(_EarlyStop):
                                _forward_model(self.model, inp)
                finally:
                    for h in handles:
                        h.remove()

                for members, dim in chunk:
                    leader = members[0]
                    mats_l = acc.pop(leader)
                    tc_tr = float(torch.trace(mats_l["Tc"]).item())
                    tg_tr = float(torch.trace(mats_l["Tg"]).item())
                    if tc_tr <= 0.0 or tg_tr <= 0.0:
                        raise RuntimeError(f"Zero-trace activation statistics for group {leader}.")
                    sc = (1.0 - w_dec) * (mats_l["Tc"] / tc_tr)
                    sg = (1.0 - w_dec) * (mats_l["Tg"] / tg_tr)
                    if w_dec > 0.0:
                        dc_tr = float(torch.trace(mats_l["Dc"]).item())
                        dg_tr = float(torch.trace(mats_l["Dg"]).item())
                        if dc_tr <= 0.0 or dg_tr <= 0.0:
                            raise RuntimeError(
                                f"Zero-trace decision-position statistics for group {leader}."
                            )
                        sc = sc + w_dec * (mats_l["Dc"] / dc_tr)
                        sg = sg + w_dec * (mats_l["Dg"] / dg_tr)
                    # Keep finalized matrices on CPU to minimize GPU memory across sweeps.
                    collected.append(
                        GroupStats(
                            leader=leader,
                            members=list(members),
                            dim=dim,
                            sc=sc.cpu(),
                            sg=sg.cpu(),
                        )
                    )
                if stats_dev.type == "cuda":
                    torch.cuda.empty_cache()

            self._group_stats = collected
            return collected
        finally:
            if was_training:
                self.model.train()

    def apply(
        self,
        mu: float = 1.0,
        *,
        inplace: bool = True,
    ) -> CCFResult:
        """Apply CCF for a given ``mu`` using previously collected statistics.

        Always filters from the *original* SFT ``lora_A`` snapshot captured at initialization,
        so calling ``apply`` repeatedly with different ``mu`` values is exact and idempotent.
        """
        if not self._group_stats or self._resolved_w_dec is None:
            raise RuntimeError("Call `collect(domain_probes, general_probes)` before `apply()`.")

        model_device = _infer_model_device(self.model)
        solve_dev = resolve_stats_device(model_device, self.config.stats_device)

        repaired: dict[str, torch.Tensor] = {}
        rel_changes: dict[str, float] = {}

        for group in self._group_stats:
            sc_dev = group.sc.to(device=solve_dev, dtype=torch.float64)
            sg_dev = group.sg.to(device=solve_dev, dtype=torch.float64)
            for name in group.members:
                orig_a = self._original_lora_a[name]
                a_prime = compute_ccf_filter(
                    orig_a.to(device=solve_dev),
                    sc_dev,
                    sg_dev,
                    mu=mu,
                    eps_rel=self.config.eps_rel,
                ).cpu()
                denom = float(orig_a.float().norm().item())
                diff = float((a_prime.float() - orig_a.float()).norm().item())
                rel_changes[name] = diff / denom if denom > 0.0 else 0.0
                repaired[name] = a_prime

                if inplace:
                    param = _get_lora_a_weight(self.modules[name], self.config.adapter_name)
                    with torch.no_grad():
                        param.copy_(a_prime.to(device=param.device, dtype=param.dtype))

        mean_rel = sum(rel_changes.values()) / max(len(rel_changes), 1)
        return CCFResult(
            mu=mu,
            w_dec=self._resolved_w_dec,
            num_modules=len(repaired),
            num_groups=len(self._group_stats),
            mean_relative_change=mean_rel,
            per_module_relative_change=rel_changes,
            repaired_lora_a=repaired,
        )

    def restore(self) -> None:
        """Restore the original SFT ``lora_A`` weights into ``model``."""
        for name, orig_a in self._original_lora_a.items():
            param = _get_lora_a_weight(self.modules[name], self.config.adapter_name)
            with torch.no_grad():
                param.copy_(orig_a.to(device=param.device, dtype=param.dtype))


def repair_lora(
    model: nn.Module,
    tokenizer: TokenizerLike | None,
    *,
    domain_probes: Sequence[ProbeItem],
    general_probes: Sequence[ProbeItem],
    mu: float | Sequence[float] = 1.0,
    w_dec: float | Literal["auto"] = "auto",
    eps_rel: float = 0.1,
    max_length: int = 8192,
    adapter_name: str = "default",
    memory_budget_gb: float = 16.0,
    stats_device: Literal["auto", "cuda", "cpu"] = "auto",
    chat_template_kwargs: Mapping[str, Any] | None = None,
    inplace: bool = True,
) -> CCFResult | dict[float, CCFResult]:
    """One-call post-hoc Contrastive Covariance Filtering for a LoRA-adapted model.

    If ``mu`` is a single float, returns a ``CCFResult`` (and updates ``model`` in-place
    when ``inplace=True``). If ``mu`` is a sequence of floats (e.g. ``[0.25, 1.0, 4.0]``),
    collects covariance statistics once and returns ``{mu_val: CCFResult}`` without
    mutating ``model`` in-place.
    """
    repairer = CCFRepairer(
        model,
        tokenizer,
        w_dec=w_dec,
        eps_rel=eps_rel,
        max_length=max_length,
        adapter_name=adapter_name,
        memory_budget_gb=memory_budget_gb,
        stats_device=stats_device,
        chat_template_kwargs=chat_template_kwargs,
    )
    repairer.collect(domain_probes, general_probes)
    if isinstance(mu, (int, float)):
        return repairer.apply(float(mu), inplace=inplace)
    return {float(m): repairer.apply(float(m), inplace=False) for m in mu}
