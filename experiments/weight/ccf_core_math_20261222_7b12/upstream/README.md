# `ccf-lora`: Contrastive Covariance Filtering for Post-Hoc LoRA Repair

[![arXiv](https://img.shields.io/badge/arXiv-2612.31817-b31b1b.svg)](https://arxiv.org/abs/2612.31817)
[![Papers with Code](https://img.shields.io/badge/Papers%20with%20Code-2612.31817-21cbce.svg)](https://paperswithcode.co/paper/2612.31817)
[![CI](https://github.com/SoheylM/ccf-lora/actions/workflows/ci.yml/badge.svg)](https://github.com/SoheylM/ccf-lora/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](pyproject.toml)

Post-hoc, zero-retraining repair for catastrophic forgetting and safety drift in LoRA fine-tuned LLMs. Given an existing LoRA adapter, `ccf-lora` runs a single gradient-free forward pass on small domain and general-text probe sets and updates only the LoRA input factor $A$ in closed form.

- **Paper:** [*From Weight-Space Surgery to Contrastive Filtering: Post-Hoc Repair of LoRA Fine-Tuning Drift*](https://arxiv.org/abs/2612.31817) — Soheyl Massoudi, Nathan Corecco, Gregory Duthé, Mark Fuge (ETH Zurich)
- **Pre-trained & repaired LoRA adapters:** [`SoheylM/ccf-lora-adapters`](https://huggingface.co/SoheylM/ccf-lora-adapters)
- **Autonomous agent work logs & scripts (16 runs):** [`SoheylM/ccf-wsp-agent-logs`](https://huggingface.co/datasets/SoheylM/ccf-wsp-agent-logs)

---

## Installation

```bash
# Core library (PyTorch only)
pip install git+https://github.com/SoheylM/ccf-lora.git

# With Hugging Face / PEFT / safetensors support (recommended for LLMs & CLI)
pip install "ccf-lora[hf] @ git+https://github.com/SoheylM/ccf-lora.git"
```

For local development:

```bash
git clone https://github.com/SoheylM/ccf-lora.git
cd ccf-lora
pip install -e ".[all]"
```

---

## Quickstart

### Python API

```python
from ccf_lora import repair_lora

# domain_probes / general_probes accept:
# - list[str]              (raw text -> w_dec=0.0)
# - list[tuple[str, str]]  ((prompt, response) pairs -> w_dec=0.5)
# - list[list[dict]]       (chat messages via apply_chat_template -> w_dec=0.5)
result = repair_lora(
    model,
    tokenizer,
    domain_probes=domain_pairs,
    general_probes=general_pairs,
    mu=1.0,         # or mu=[0.25, 1.0, 4.0] to sweep multiple values in one pass
    w_dec="auto",
)
model.save_pretrained("./adapter_ccf")
```

### CLI

```bash
ccf-repair \
  --base Qwen/Qwen3.5-4B \
  --adapter ./sft_adapter \
  --domain ./domain_probes.jsonl \
  --general ./general_probes.jsonl \
  --mu 0.25,1.0,4.0 \
  --out ./repaired_adapters
```

Each value in `--mu` writes a drop-in PEFT directory (`mu1/adapter_model.safetensors` + `adapter_config.json`) compatible with PEFT, Transformers, and vLLM.

---

## How It Works

For a trained LoRA adapter $\Delta W = s B A$ ($A \in \mathbb{R}^{r \times d}$, $B \in \mathbb{R}^{m \times r}$), CCF runs one forward pass over small domain ($\mathcal{P}_c$) and general-text ($\mathcal{P}_g$) probe sets to accumulate trace-normalized input second moments in FP64:

$$
S_c = (1 - w_{\mathrm{dec}})\frac{T_c}{\mathrm{tr}(T_c)} + w_{\mathrm{dec}}\frac{D_c}{\mathrm{tr}(D_c)}, \qquad S_g = (1 - w_{\mathrm{dec}})\frac{T_g}{\mathrm{tr}(T_g)} + w_{\mathrm{dec}}\frac{D_g}{\mathrm{tr}(D_g)}
$$

It then applies a closed-form filter to $A$ while leaving $B$ and $W_0$ untouched (globally optimal for the full layer; Corollary 1):

$$
A' = A\,(S_c + \varepsilon I)\,(\mu S_g + S_c + \varepsilon I)^{-1}, \qquad \varepsilon = \frac{0.1}{d}.
$$

In the generalized eigenspace of $(S_c + \varepsilon I, S_g)$, this acts as a contractive Rayleigh-quotient gate $\gamma_i / (\gamma_i + \mu)$, equivalent to a single-step trace-normalized RegMean solve on $A$ against the frozen base model (Proposition 1).

- **Architecture-agnostic:** automatically detects PEFT `lora_A`/`lora_B` modules and groups projections sharing an input tensor (`Q/K/V`, `Gate/Up`, DeltaNet/SSM) at runtime.
- **Multi-μ in one pass:** sweep an entire Pareto frontier (e.g., $\mu \in \{0.25, 1, 4, 16\}$) from a single forward pass.
- **Portable:** runs on CUDA, Apple Silicon (MPS), ROCm, and CPU (FP64 Cholesky on CUDA when available, CPU fallback otherwise).

---

## Reproducing the Paper

All benchmark scripts and figure generators live in [`experiments/`](experiments/README.md) with two entry points:

1. **Fast path (pre-trained adapters):** download the SFT and repaired LoRA checkpoints from [`SoheylM/ccf-lora-adapters`](https://huggingface.co/SoheylM/ccf-lora-adapters) and run `ccf-repair` or evaluation directly.
2. **From scratch:** train the LoRA SFT adapters and baselines on public Hugging Face datasets (`MetaMathQA`, `Dolly-15k`, `No-Robots`, `WikiText-2`, `C4`), then run CCF and regenerate the figures.

See [`experiments/README.md`](experiments/README.md) for exact commands.

---

## Formal Lean 4 Proofs

All algebraic statements in **Proposition 1** (including explicit ridge regularization $+\varepsilon \|A' - A\|_F^2$) and **Corollary 1** (global optimality of leaving $B$ untouched over $\mathbb{R}^{m \times d}$) are machine-checked in Lean 4 with zero `sorry` and standard axioms only (`propext`, `Quot.sound`):

```bash
lean proofs/FCProofs.lean
```

---

## Repository Layout

```text
ccf-lora/
├── ccf_lora/       # Core library (API, hooks, FP64 Cholesky, probes, CLI)
├── proofs/         # Lean 4 formal proofs of Prop. 1 & Cor. 1 (FCProofs.lean)
├── tests/          # Fast CPU & MPS pytest suite
├── examples/       # Self-contained runnable quickstart
└── experiments/    # Paper benchmarks (Math, Safety, forensics, figures)
```

---

## Citation

```bibtex
@article{massoudi2026ccf,
  title   = {From Weight-Space Surgery to Contrastive Filtering: Post-Hoc Repair of LoRA Fine-Tuning Drift},
  author  = {Massoudi, Soheyl and Corecco, Nathan and Duth{\'e}, Gregory and Fuge, Mark},
  journal = {arXiv preprint arXiv:2612.31817},
  year    = {2026}
}
```
