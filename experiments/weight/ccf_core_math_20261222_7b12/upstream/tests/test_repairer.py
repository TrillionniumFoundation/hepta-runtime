"""End-to-end integration tests for CCFRepairer, runtime grouping, probes, and CPU/MPS."""

from __future__ import annotations

from pathlib import Path

import pytest
import torch
import torch.nn as nn

from ccf_lora import CCFRepairer, EncodedProbe, encode_probes, load_probes_jsonl, repair_lora


class MockLoRALinear(nn.Module):
    def __init__(self, in_features: int, out_features: int, rank: int = 4) -> None:
        super().__init__()
        self.base = nn.Linear(in_features, out_features, bias=False)
        self.lora_A = nn.ModuleDict({"default": nn.Linear(in_features, rank, bias=False)})
        self.lora_B = nn.ModuleDict({"default": nn.Linear(rank, out_features, bias=False)})
        self.scaling = 2.0

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.base(x) + self.scaling * self.lora_B["default"](self.lora_A["default"](x))


class MockTransformerBlock(nn.Module):
    """6 LoRA modules sharing 3 distinct input tensors: (q,k,v), (gate,up), (down)."""

    def __init__(self, vocab: int = 64, d: int = 24, d_ff: int = 32, rank: int = 4) -> None:
        super().__init__()
        self.embed = nn.Embedding(vocab, d)
        self.q_proj = MockLoRALinear(d, d, rank)
        self.k_proj = MockLoRALinear(d, d, rank)
        self.v_proj = MockLoRALinear(d, d, rank)
        self.gate_proj = MockLoRALinear(d, d_ff, rank)
        self.up_proj = MockLoRALinear(d, d_ff, rank)
        self.down_proj = MockLoRALinear(d_ff, d, rank)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        h = self.embed(input_ids)
        attn = self.q_proj(h) + self.k_proj(h) + self.v_proj(h)
        h2 = torch.relu(attn)
        mid = torch.nn.functional.silu(self.gate_proj(h2)) * self.up_proj(h2)
        return self.down_proj(mid)


class DummyTokenizer:
    def __call__(self, text: str, **kwargs: object) -> dict[str, list[int]]:
        ids = [1 + (ord(c) % 60) for c in text]
        return {"input_ids": ids or [1]}

    def apply_chat_template(
        self,
        messages: list[dict[str, str]],
        tokenize: bool = True,
        add_generation_prompt: bool = False,
        **kwargs: object,
    ) -> list[int]:
        joined = "|".join(f"{m['role']}:{m['content']}" for m in messages)
        if add_generation_prompt:
            joined += "|assistant:"
        return self(joined)["input_ids"]


def _toy_probes(seed: int = 0) -> tuple[list[EncodedProbe], list[EncodedProbe]]:
    g = torch.Generator().manual_seed(seed)
    dom = [
        EncodedProbe(input_ids=torch.randint(0, 32, (12,), generator=g).tolist(), decision_index=5)
        for _ in range(10)
    ]
    gen = [
        EncodedProbe(input_ids=torch.randint(32, 64, (12,), generator=g).tolist(), decision_index=5)
        for _ in range(10)
    ]
    return dom, gen


def test_runtime_grouping_and_b_untouched() -> None:
    torch.manual_seed(0)
    model = MockTransformerBlock()
    dom, gen = _toy_probes()

    orig_b = {
        name: mod.lora_B["default"].weight.detach().clone()
        for name, mod in model.named_modules()
        if isinstance(mod, MockLoRALinear)
    }

    repairer = CCFRepairer(model, tokenizer=None, w_dec="auto")
    repairer.collect(dom, gen)

    # 6 LoRA modules -> exactly 3 groups: {q,k,v}, {gate,up}, {down}
    group_sets = [set(g) for g in repairer.groups]
    assert len(group_sets) == 3
    assert {"q_proj", "k_proj", "v_proj"} in group_sets
    assert {"gate_proj", "up_proj"} in group_sets
    assert {"down_proj"} in group_sets

    res = repairer.apply(mu=4.0, inplace=True)
    assert res.w_dec == 0.5
    assert res.num_modules == 6
    assert res.num_groups == 3
    assert res.mean_relative_change > 0.0

    # B weights must be strictly untouched (Corollary 1)
    for name, mod in model.named_modules():
        if isinstance(mod, MockLoRALinear):
            assert torch.equal(mod.lora_B["default"].weight, orig_b[name])


def test_multi_mu_sweep_and_restore() -> None:
    torch.manual_seed(1)
    model = MockTransformerBlock()
    dom, gen = _toy_probes(seed=2)
    orig_q_a = model.q_proj.lora_A["default"].weight.detach().clone()

    results = repair_lora(
        model,
        tokenizer=None,
        domain_probes=dom,
        general_probes=gen,
        mu=[0.0, 1.0, 4.0],
    )
    assert isinstance(results, dict)
    assert set(results.keys()) == {0.0, 1.0, 4.0}
    assert results[0.0].mean_relative_change == pytest.approx(0.0, abs=1e-7)
    assert results[4.0].mean_relative_change > results[1.0].mean_relative_change
    # Multi-mu sweep does not mutate model in-place
    assert torch.equal(model.q_proj.lora_A["default"].weight, orig_q_a)


def test_probe_formats_and_jsonl(tmp_path: Path) -> None:
    tok = DummyTokenizer()
    raw = encode_probes(["hello world"], tok)
    assert raw[0].decision_index is None

    pair = encode_probes([("prompt", "answer")], tok)
    assert pair[0].decision_index == len("prompt") - 1

    chat = encode_probes(
        [[{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"}]],
        tok,
    )
    assert chat[0].decision_index is not None

    jf = tmp_path / "probes.jsonl"
    jf.write_text('{"prompt": "abc", "response": "def"}\n{"text": "raw"}\n', encoding="utf-8")
    loaded = load_probes_jsonl(jf)
    assert loaded == [("abc", "def"), "raw"]


@pytest.mark.skipif(
    not (hasattr(torch.backends, "mps") and torch.backends.mps.is_available()),
    reason="Apple Silicon MPS not available",
)
def test_apple_mps_forward_with_cpu_fp64_fallback() -> None:
    torch.manual_seed(0)
    model = MockTransformerBlock().to("mps")
    dom, gen = _toy_probes(seed=3)
    res = repair_lora(
        model,
        tokenizer=None,
        domain_probes=dom,
        general_probes=gen,
        mu=2.0,
        w_dec="auto",
        stats_device="auto",
    )
    assert not isinstance(res, dict)
    assert res.num_modules == 6
    assert res.num_groups == 3
    assert model.q_proj.lora_A["default"].weight.device.type == "mps"
    assert torch.isfinite(model.q_proj.lora_A["default"].weight).all()
