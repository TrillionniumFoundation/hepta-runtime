"""Prespecified QVI fast-age training and a function-preserving coordinate repair.

Official test data are not loaded. This development experiment measures trainability
on the existing train/dev partition, with all outcomes and wall times retained.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import time

import numpy as np
import torch
from torch import nn
from torch.nn import functional as F

import neuron_fast

base = neuron_fast.base
HERE = Path(__file__).resolve().parent
SEEDS = (271, 577, 911)
ARMS = ("qvi", "qvi_anchored", "memory", "frozen", "mlp")
EPOCHS, BATCH, LR, REPEATS = 20, 256, .02, 10


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def record(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def convert(rows):
    xy = rows[:, :16].astype(np.float32).reshape(-1, 8, 2) / 50. - 1.
    change = np.concatenate((np.zeros_like(xy[:, :1]), np.diff(xy, axis=1)), axis=1)
    position = np.broadcast_to(np.linspace(-1, 1, 8, dtype=np.float32)[None, :, None],
                               (*xy.shape[:2], 1))
    return (np.repeat(np.concatenate((xy, change, position), axis=-1), REPEATS, axis=1),
            rows[:, -1].astype(np.int64))


class Mlp(nn.Module):
    def __init__(self, seed, device):
        super().__init__()
        generator = torch.Generator(device="cpu").manual_seed(seed)
        self.w1 = nn.Parameter((.25 * torch.randn((16, 6), generator=generator)).to(device))
        self.b1 = nn.Parameter(torch.zeros(6, device=device))
        self.w2 = nn.Parameter((.05 * torch.randn((6, 10), generator=generator)).to(device))
        self.b2 = nn.Parameter(torch.zeros(10, device=device))

    def forward(self, x):
        return torch.tanh(x[:, ::REPEATS, :2].reshape(len(x), 16) @ self.w1 + self.b1) @ self.w2 + self.b2


class Anchored(nn.Module):
    def __init__(self, seed, train, device):
        super().__init__()
        self.core = neuron_fast.Network("qvi", seed, dtype=torch.float32, device=device)
        anchor = torch.zeros((1, train.shape[1], 5), dtype=train.dtype, device=device)
        anchor[:, :, 4] = train[:1, :, 4]
        self.register_buffer("anchor", anchor)
        with torch.no_grad():
            features = torch.cat([self.core(train[i:i+BATCH], return_features=True)
                                  for i in range(0, len(train), BATCH)])
            scale = features.std(0, unbiased=False).clamp_min(1e-4)
            self.register_buffer("scale", scale)
            first_anchor = self.core(anchor, return_features=True)
            self.core.offset.add_((first_anchor @ self.core.readout).squeeze(0))
            self.core.readout.mul_(scale[:, None])

    def forward(self, x):
        features = self.core(x, return_features=True)
        anchor_features = self.core(self.anchor, return_features=True)
        return (features - anchor_features) / self.scale @ self.core.readout + self.core.offset


def sync(device):
    if device == "cuda":
        torch.cuda.synchronize()


def score(net, x, y, numerical=False):
    logits = []
    mass, escape, minimum = 0., 0., 1.
    features = []
    with torch.no_grad():
        for i in range(0, len(x), BATCH):
            batch = x[i:i+BATCH]
            logits.append(net(batch))
            if numerical:
                core = net.core if isinstance(net, Anchored) else net
                if isinstance(core, neuron_fast.Network):
                    result = core(batch, diagnostics=True)
                    features.append(result["features"])
                    if core.arm != "memory":
                        mass = max(mass, float(result["maximum_mass_error"]))
                        escape = max(escape, float(result["escape"].max()))
                        minimum = min(minimum, float(result["minimum_probability"]))
        joined = torch.cat(logits)
        result = dict(cross_entropy=float(F.cross_entropy(joined, y)),
                      accuracy=float((joined.argmax(-1) == y).float().mean()),
                      maximum_mass_error=mass, maximum_escape=escape, minimum_probability=minimum)
        if features:
            stats = torch.cat(features).std(0, unbiased=False)
            result["feature_std"] = stats.cpu().tolist()
    if not np.isfinite([result[k] for k in ("cross_entropy", "accuracy", "maximum_mass_error", "maximum_escape", "minimum_probability")]).all():
        raise ArithmeticError("Nonfinite evaluation")
    if numerical and (mass > 1e-4 or escape > 1e-7 or minimum < -1e-7):
        raise ArithmeticError("Numerical admissibility gate failed")
    return result, joined


def save(net, path):
    np.savez_compressed(path, **{k: v.detach().cpu().numpy() for k, v in net.state_dict().items()})


def device_profile():
    """Measure the exact training batch before choosing its execution device."""
    rng = np.random.default_rng(286401)
    array = rng.normal(0, .5, (BATCH, 80, 5)).astype(np.float32)
    labels = np.arange(BATCH) % 10
    times = {}
    for device in ("cpu", "cuda"):
        net = neuron_fast.Network("qvi", 286401, dtype=torch.float32, device=device)
        x, y = torch.from_numpy(array).to(device), torch.from_numpy(labels).to(device)
        timings = []
        for i in range(4):
            net.zero_grad(set_to_none=True)
            sync(device)
            started = time.perf_counter()
            F.cross_entropy(net(x), y).backward()
            sync(device)
            if i:
                timings.append(time.perf_counter()-started)
        times[device] = timings
        del net, x, y
    # Fixed rule: GPU is default unless the CPU median is at least 20% lower.
    selected = "cpu" if np.median(times["cpu"]) < .8*np.median(times["cuda"]) else "cuda"
    return dict(times=times, selected=selected, rule="CPU median < 0.8 GPU median; otherwise GPU")


def train_one(arm, seed, train, dev, device, out):
    started = time.perf_counter()
    if arm == "mlp":
        net = Mlp(seed, device)
    elif arm == "qvi_anchored":
        net = Anchored(seed, train[0], device)
    else:
        net = neuron_fast.Network(arm, seed, dtype=torch.float32, device=device)
    name = f"{arm}_{seed}"
    save(net, out/f"{name}_initial.npz")
    parity = None
    if arm == "qvi_anchored":
        reference = neuron_fast.Network("qvi", seed, dtype=torch.float32, device=device)
        with torch.no_grad():
            parity = max(float((net(dev[0][i:i+BATCH])-reference(dev[0][i:i+BATCH])).abs().max())
                         for i in range(0, len(dev[0]), BATCH))
        if parity > 2e-6:
            raise ArithmeticError("Initial function changed under anchor coordinates")
    optimizer = torch.optim.Adam(net.parameters(), lr=LR)
    rng = np.random.default_rng(seed+1000000)
    history = []
    steps = clipped = 0
    best = float("inf")
    selected_epoch = 0
    first_step = None
    if device == "cuda":
        torch.cuda.reset_peak_memory_stats()
    for epoch in range(EPOCHS+1):
        mean_loss = 0.
        norm_max = 0.
        if epoch:
            permutation = rng.permutation(len(train[0]))
            for i in range(0, len(permutation), BATCH):
                indices = torch.as_tensor(permutation[i:i+BATCH], device=device)
                optimizer.zero_grad(set_to_none=True)
                xb, yb = train[0][indices], train[1][indices]
                loss = F.cross_entropy(net(xb), yb)
                loss.backward()
                norm = torch.nn.utils.clip_grad_norm_(net.parameters(), 5., error_if_nonfinite=True)
                norm_max = max(norm_max, float(norm))
                clipped += int(norm > 5.)
                optimizer.step()
                if steps == 0:
                    with torch.no_grad():
                        after = float(F.cross_entropy(net(xb), yb))
                    first_step = dict(before=float(loss), after=after, unclipped_norm=float(norm))
                mean_loss += len(indices)*float(loss.detach())
                steps += 1
        if epoch % 5 == 0:
            metric, logits = score(net, *dev, numerical=True)
            sync(device)
            row = dict(epoch=epoch, elapsed_seconds=time.perf_counter()-started,
                       train_online_cross_entropy=mean_loss/len(train[0]) if epoch else None,
                       last_epoch_max_gradient_norm=norm_max, **metric)
            history.append(row)
            save(net, out/f"{name}_epoch{epoch}.npz")
            if metric["cross_entropy"] < best:
                best, selected_epoch = metric["cross_entropy"], epoch
                save(net, out/f"{name}_selected.npz")
                np.savez_compressed(out/f"{name}_dev_predictions.npz", logits=logits.cpu().numpy(), labels=dev[1].cpu().numpy())
            result = dict(arm=arm, seed=seed, device=device, epochs_completed=epoch,
                          parameters=sum(p.numel() for p in net.parameters()), steps=steps,
                          clipped_steps=clipped, initial_function_error=parity, first_step=first_step,
                          selected_epoch=selected_epoch, history=history,
                          elapsed_seconds=time.perf_counter()-started,
                          peak_cuda_allocated_bytes=torch.cuda.max_memory_allocated() if device=="cuda" else None)
            record(out/f"{name}_REPORT.json", result)
            print(json.dumps(dict(arm=arm, seed=seed, **row)), flush=True)
        torch.save(dict(model=net.state_dict(), optimizer=optimizer.state_dict(),
                        rng_state=rng.bit_generator.state, epoch=epoch, steps=steps,
                        clipped_steps=clipped, history=history, selected_epoch=selected_epoch,
                        best=best, seed=seed, arm=arm), out/f"{name}_resume.pt")
    return result


def main():
    total = time.perf_counter()
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)
    torch.backends.cuda.matmul.allow_tf32 = False
    torch.backends.cudnn.allow_tf32 = False
    if not torch.cuda.is_available():
        raise RuntimeError("Declared CPU/GPU comparison requires the requested CUDA runtime")
    qualification = json.loads((HERE/"cloud_results/QUALIFICATION.json").read_text())
    if qualification["status"] != "PASS" or qualification["source_sha256"]["neuron_fast.py"] != sha(HERE/"neuron_fast.py"):
        raise RuntimeError("Exact source qualification missing")
    with np.load(HERE/"data/pendigits_train_only.npz", allow_pickle=False) as data:
        if data.files != ["train"]:
            raise ValueError("Expected only official training rows")
        raw = data["train"]
    rng = np.random.default_rng(20261208851)
    fit, dev = [], []
    for label in range(10):
        indices = rng.permutation(np.flatnonzero(raw[:, -1] == label))
        count = len(indices)//5
        dev.extend(indices[:count]); fit.extend(indices[count:])
    fit, dev = np.sort(fit), np.sort(dev)
    out = HERE/"results"
    out.mkdir(exist_ok=False)
    np.savez_compressed(out/"split.npz", fit=fit, validation=dev)
    protocol = dict(schema="hcsn.fast-age-trainability.v1", seeds=SEEDS, arms=ARMS,
                    epochs=EPOCHS, batch=BATCH, learning_rate=LR, fit_rows=len(fit), dev_rows=len(dev),
                    split_seed=20261208851, official_test_loaded=False,
                    selection="Smallest dev cross entropy at epochs 0,5,10,15,20; earliest tie",
                    coordinate_arm="Same initial QVI function; fixed training-only feature scale >=1e-4 and dynamic label-free spatial-zero anchor; true anchor gradients",
                    comparisons="Same data/epochs/optimizer; device choice measured before fit; not equal wall-time or writer-disjoint evaluation",
                    task_clock="8 arc-length-resampled positions, 10 internal numerical ticks each, not physical sensor time",
                    runtime=dict(python=platform.python_version(), torch=torch.__version__, cuda=torch.version.cuda,
                                 gpu=torch.cuda.get_device_name(0), cpu=platform.processor(), threads=1,
                                 cublas_workspace=os.environ.get("CUBLAS_WORKSPACE_CONFIG")),
                    sources={str(p.relative_to(HERE)):sha(p) for p in HERE.rglob("*")
                             if p.is_file() and p.suffix in (".py", ".npz") and "__pycache__" not in p.parts})
    record(out/"PROTOCOL.json", protocol)
    profile = device_profile()
    record(out/"DEVICE_PROFILE.json", profile)
    print(json.dumps(dict(device_profile=profile)), flush=True)
    device = profile["selected"]
    train = tuple(torch.from_numpy(a).to(device) for a in convert(raw[fit]))
    validation = tuple(torch.from_numpy(a).to(device) for a in convert(raw[dev]))
    run_seed = int(os.environ["HCSN_RUN_SEED"])
    if run_seed not in SEEDS:
        raise ValueError("Seed outside the prespecified campaign")
    protocol["segment_seed"] = run_seed
    record(out/"PROTOCOL.json", protocol)
    reports = []
    for seed in (run_seed,):
        for arm in ARMS:
            reports.append(train_one(arm, seed, train, validation, device, out))
    record(out/"RESULT.json", dict(success=True, protocol=protocol, profile=profile, reports=reports,
                                   elapsed_seconds=time.perf_counter()-total))
    print(json.dumps(dict(success=True, elapsed_seconds=time.perf_counter()-total)), flush=True)


if __name__ == "__main__":
    main()
