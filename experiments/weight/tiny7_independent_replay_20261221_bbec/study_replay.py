#!/usr/bin/env python3
"""Tiny7 independent replay after executor data loss.

This is newly authored source, not a byte restoration of the original study.py.
The historical test set has already been exposed.  This program does not recover
old training logs and must never be described as a new future holdout experiment.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import struct
import sys
import time
from datetime import datetime
from contextlib import contextmanager
from pathlib import Path

for _thread_environment_name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_thread_environment_name] = "1"

import numpy as np
import torch

ORIGINAL_SOURCE_SHA256 = "6362418ca07a3fbedde30a0513b39d4573bb63ea2f7db752703e29963e650fb8"
REPLAY_ID = "tiny7-independent-replay-after-executor-loss-v1"
FROZEN_PROTOCOL_SHA256 = "912083b1007ac024026519b67a0b7c32297debf1e63d1ddda6a6d16baeb58553"
ARMS = ("noop", "train_class_prior", "ce_ridge", "ce_same_j_adam1000",
        "brier_ridge", "brier_same_j_adam1000", "ce_permuted_labels",
        "ce_norm_matched_random", "brier_norm_matched_random", "head_ce", "head_brier",
        "full_ce", "full_brier", "aspire_naive_neuron_drop", "aspire_schur_absorption")
EXCLUDED = {"train_class_prior", "ce_permuted_labels", "ce_norm_matched_random",
            "brier_norm_matched_random", "aspire_naive_neuron_drop"}
DTYPE = np.dtype("<f4")
PARAMETER_NAMES = ("fc1.weight", "fc1.bias", "fc2.weight", "fc2.bias")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256")
    return digest.hexdigest()


def json_bytes(value) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json_bytes(value)
    temporary = path.with_name(path.name + ".writing")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


class Costs:
    """Disjoint caller-owned CPU/wall scopes; nested scopes are rejected."""
    def __init__(self):
        self.values = {}
        self.active = None

    @contextmanager
    def measure(self, name: str):
        require(self.active is None, "nested cost scopes are not additive")
        self.active = name
        wall, cpu = time.perf_counter(), time.process_time()
        try:
            yield
        finally:
            entry = self.values.setdefault(name, {"wall_seconds": 0., "cpu_seconds": 0., "calls": 0})
            entry["wall_seconds"] += time.perf_counter() - wall
            entry["cpu_seconds"] += time.process_time() - cpu
            entry["calls"] += 1
            self.active = None


def save_tensors(path: Path, tensors: dict[str, np.ndarray], metadata=None) -> dict:
    """Minimal interoperable safetensors: contiguous, finite little-endian F32."""
    header, chunks, offset = {}, [], 0
    for name in sorted(tensors):
        array = np.ascontiguousarray(tensors[name], dtype=DTYPE)
        require(bool(np.isfinite(array).all()), f"nonfinite tensor: {name}")
        raw = array.tobytes(order="C")
        header[name] = {"dtype": "F32", "shape": list(array.shape),
                        "data_offsets": [offset, offset + len(raw)]}
        chunks.append(raw)
        offset += len(raw)
    if metadata:
        header["__metadata__"] = {str(k): str(v) for k, v in metadata.items()}
    encoded = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode()
    encoded += b" " * (-len(encoded) % 8)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(struct.pack("<Q", len(encoded)) + encoded + b"".join(chunks))
    loaded, _ = load_tensors(path)
    for name, array in tensors.items():
        expected = np.ascontiguousarray(array, dtype=DTYPE)
        require(loaded[name].shape == expected.shape and
                loaded[name].tobytes() == expected.tobytes(), "safetensors roundtrip mismatch")
    return {"sha256": file_sha256(path), "bytes": path.stat().st_size,
            "tensor_names": sorted(tensors), "roundtrip_f32_bitwise": True,
            "parameter_content_sha256": sha256_bytes(json_bytes({k: v for k, v in header.items() if k != "__metadata__"}) + b"".join(chunks))}


def load_tensors(path: Path) -> tuple[dict[str, np.ndarray], dict]:
    raw = path.read_bytes()
    require(len(raw) >= 8, "truncated safetensors")
    size = struct.unpack("<Q", raw[:8])[0]
    require(0 < size <= 1_000_000 and 8 + size <= len(raw), "invalid safetensors header")
    header, arrays, spans = json.loads(raw[8:8 + size]), {}, []
    payload = memoryview(raw)[8 + size:]
    for name, item in header.items():
        if name == "__metadata__":
            continue
        require(item["dtype"] == "F32", "only F32 tensors are accepted")
        shape = tuple(item["shape"])
        require(all(type(x) is int and x >= 0 for x in shape), "invalid tensor shape")
        start, end = item["data_offsets"]
        require(0 <= start <= end <= len(payload), "tensor offsets out of range")
        require(end - start == math.prod(shape) * 4, "tensor byte length mismatch")
        spans.append((start, end))
        arrays[name] = np.frombuffer(payload[start:end], dtype=DTYPE).reshape(shape).copy()
        require(bool(np.isfinite(arrays[name]).all()), "nonfinite stored tensor")
    cursor = 0
    for start, end in sorted(spans):
        require(start == cursor, "safetensors overlap or gap")
        cursor = end
    require(cursor == len(payload), "unclaimed tensor bytes")
    return arrays, header.get("__metadata__", {})


class Tiny7(torch.nn.Module):
    def __init__(self):
        super().__init__()
        self.fc1 = torch.nn.Linear(24, 32)
        self.fc2 = torch.nn.Linear(32, 7)

    def forward(self, x):
        return self.fc2(torch.tanh(self.fc1(x)))

    def arrays(self):
        return {name: value.detach().cpu().numpy().copy()
                for name, value in self.state_dict().items()}

    def load_arrays(self, arrays):
        require(set(arrays) == set(PARAMETER_NAMES), "unexpected model parameter names")
        self.load_state_dict({name: torch.from_numpy(array.copy())
                              for name, array in arrays.items()}, strict=True)
        require(sum(p.numel() for p in self.parameters()) == 1031, "parameter count mismatch")
        return self


def clone_model(model: Tiny7) -> Tiny7:
    return Tiny7().load_arrays(model.arrays())


def forward(model: Tiny7, x: np.ndarray, hidden=False, batch_size=8192):
    model.eval()
    logits, representations = [], []
    with torch.inference_mode():
        for start in range(0, len(x), batch_size):
            xb = torch.from_numpy(np.ascontiguousarray(x[start:start + batch_size], dtype=np.float32))
            h = torch.tanh(model.fc1(xb))
            logits.append(model.fc2(h).numpy().copy())
            if hidden:
                representations.append(h.numpy().copy())
    z = np.concatenate(logits) if logits else np.empty((0, 7), np.float32)
    require(bool(np.isfinite(z).all()), "nonfinite real Torch F32 forward")
    if hidden:
        h = np.concatenate(representations) if representations else np.empty((0, 32), np.float32)
        return z, h
    return z


def probabilities(logits: np.ndarray):
    z = np.asarray(logits, dtype=np.float64)
    shifted = z - z.max(axis=1, keepdims=True)
    logp = shifted - np.log(np.exp(shifted).sum(axis=1, keepdims=True))
    return np.exp(logp), logp


def loss_rows(logits: np.ndarray, labels: np.ndarray):
    p, logp = probabilities(logits)
    y = np.eye(7, dtype=np.float64)[labels]
    return -logp[np.arange(len(labels)), labels], np.square(p - y).sum(axis=1)


def metrics(logits: np.ndarray, labels: np.ndarray) -> dict:
    labels = np.asarray(labels, dtype=np.int64)
    require(len(labels) > 0 and logits.shape == (len(labels), 7), "invalid metric input")
    p, _ = probabilities(logits)
    ce, brier = loss_rows(logits, labels)
    pred = np.argmax(logits, axis=1)
    correct = pred == labels
    confusion = np.zeros((7, 7), np.int64)
    np.add.at(confusion, (labels, pred), 1)
    counts = confusion.sum(axis=1)
    recall = [float(confusion[k, k] / counts[k]) if counts[k] else None for k in range(7)]
    confidence = p.max(axis=1)
    bins = np.minimum((confidence * 15).astype(np.int64), 14)
    ece, calibration = 0., []
    for k in range(15):
        mask = bins == k
        count = int(mask.sum())
        accuracy = float(correct[mask].mean()) if count else None
        mean_confidence = float(confidence[mask].mean()) if count else None
        if count:
            ece += count / len(labels) * abs(accuracy - mean_confidence)
        calibration.append({"bin": k, "count": count, "accuracy": accuracy,
                            "mean_confidence": mean_confidence})
    return {"n": len(labels), "ce": float(ce.mean()), "brier": float(brier.mean()),
            "source_clipped_nll": float(-np.log(np.clip(p[np.arange(len(labels)), labels], 1e-12, 1)).mean()),
            "correct": int(correct.sum()), "accuracy": float(correct.mean()),
            "recall": recall, "macro_recall_present_classes": float(np.mean([r for r in recall if r is not None])),
            "confusion": confusion.tolist(), "ece15": float(ece), "ece_bins": calibration,
            "metric_arithmetic": "NumPy float64 on actual Torch float32 logits; not Torch metric bitwise parity"}


def paired_rows(logits, baseline_logits, labels, anchors):
    ce, brier = loss_rows(logits, labels)
    base_ce, base_brier = loss_rows(baseline_logits, labels)
    correct = logits.argmax(axis=1) == labels
    base_correct = baseline_logits.argmax(axis=1) == labels
    delta = brier - base_brier
    days = np.asarray(anchors, dtype="datetime64[ms]").astype("datetime64[D]")
    daily = []
    for day in np.unique(days):
        mask = days == day
        daily.append({"utc_day": str(day), "n": int(mask.sum()),
                      "brier_delta_sum": float(delta[mask].sum()),
                      "ce_delta_sum": float((ce - base_ce)[mask].sum())})
    return {"wrong_to_correct": int((correct & ~base_correct).sum()),
            "correct_to_wrong": int((~correct & base_correct).sum()),
            "both_correct": int((correct & base_correct).sum()),
            "both_wrong": int((~correct & ~base_correct).sum()),
            "mean_brier_delta": float(delta.mean()), "mean_ce_delta": float((ce - base_ce).mean()),
            "daily_blocks": daily}


def load_protocol(path: Path) -> dict:
    require(file_sha256(path) == FROZEN_PROTOCOL_SHA256, "protocol differs from restored frozen original")
    protocol = read_json(path)
    require(protocol["seeds"] == [20261221, 20261222, 20261223], "unexpected seeds")
    return protocol


def utc_ms(value: str) -> int:
    moment = datetime.fromisoformat(value)
    require(moment.tzinfo is not None, "split date must include a time zone")
    return round(moment.timestamp() * 1000)


def load_dataset(path: Path, protocol: dict):
    require(file_sha256(path) == protocol["data_sha256"], "dataset identity mismatch")
    with np.load(path, allow_pickle=False) as saved:
        x = np.asarray(saved["features"], dtype=np.float32)
        y = np.asarray(saved["targets"], dtype=np.int64)
        anchors = np.asarray(saved["anchor_ms"], dtype=np.int64)
    require(x.shape == (len(y), 24) and anchors.shape == y.shape, "dataset shape mismatch")
    require(bool(np.isfinite(x).all()) and bool(((y >= 0) & (y < 7)).all()), "invalid data")
    require(bool((np.diff(anchors) > 0).all()), "anchors must be unique and increasing")
    split = protocol["split"]
    maturity = anchors + split["label_horizon_ms"]
    masks = {
        "train": maturity < utc_ms(split["train_label_maturity_strictly_before_utc"]),
        "validation": ((anchors >= utc_ms(split["validation_anchor_at_or_after_utc"])) &
                       (maturity < utc_ms(split["validation_label_maturity_strictly_before_utc"]))),
        "test": anchors >= utc_ms(split["test_anchor_at_or_after_utc"]),
    }
    count = sum(mask.astype(np.int8) for mask in masks.values())
    require(bool((count <= 1).all()), "overlapping date splits")
    masks["removed"] = count == 0
    indices = {name: np.flatnonzero(mask).astype(np.int64) for name, mask in masks.items()}
    actual = {name: len(values) for name, values in indices.items()}
    require(actual == split["expected_counts"], f"unexpected split counts: {actual}")
    return x, y, anchors, indices


def normalize_training(x: np.ndarray, train_indices):
    xt = torch.from_numpy(np.ascontiguousarray(x[train_indices], dtype=np.float32))
    mean = xt.mean(dim=0)
    std = xt.std(dim=0, correction=1).clamp(min=1e-3)
    return {"mean": mean.numpy().copy(), "std": std.numpy().copy()}


def normalize(x: np.ndarray, normalization):
    xt = torch.from_numpy(np.ascontiguousarray(x, dtype=np.float32))
    mean = torch.from_numpy(normalization["mean"])
    std = torch.from_numpy(normalization["std"])
    return ((xt - mean) / std).clamp(-6, 6).numpy().copy()


def write_npz(path: Path, **arrays):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        np.savez_compressed(stream, **arrays)


def environment_record():
    return {"python": sys.version, "numpy": np.__version__, "torch": torch.__version__,
            "device": "cpu", "threads": torch.get_num_threads(),
            "replay_id": REPLAY_ID, "original_source_sha256": ORIGINAL_SOURCE_SHA256,
            "original_source_restored": False, "test_previously_exposed": True,
            "new_future_holdout": False, "old_logs_reconstructed": False,
            "agent_inference_cost": None, "energy_measured": False,
            "replay_source_sha256": file_sha256(Path(__file__))}


def head_matrix(model: Tiny7) -> np.ndarray:
    parameters = model.arrays()
    return np.vstack((parameters["fc2.weight"].T, parameters["fc2.bias"][None, :])).astype(np.float64)


def apply_head_delta(base: Tiny7, direction: np.ndarray, eta: float) -> Tiny7:
    updated = head_matrix(base) + eta * np.asarray(direction, dtype=np.float64)
    arrays = base.arrays()
    arrays["fc2.weight"] = updated[:-1].T.astype(np.float32)
    arrays["fc2.bias"] = updated[-1].astype(np.float32)
    return Tiny7().load_arrays(arrays)


def residual_targets(logits, labels):
    p, _ = probabilities(logits)
    rce = np.eye(7, dtype=np.float64)[labels] - p
    rbrier = 2 * p * (rce - (p * rce).sum(axis=1, keepdims=True))
    return {"ce": rce, "brier": rbrier}


def quadratic_objective(h, residual, direction, ridge):
    error = h @ direction - residual
    return float(np.square(error).sum() / (2 * len(h)) +
                 ridge * np.square(direction).sum() / 2)


def quadratic_adam(m, g, residual_square_mean, settings):
    parameter = torch.zeros(g.shape, dtype=torch.float64, requires_grad=True)
    mt, gt = torch.from_numpy(m), torch.from_numpy(g)
    optimizer = torch.optim.Adam([parameter], lr=settings["adam_quadratic_lr"],
                                 betas=tuple(settings["adam_betas"]), eps=settings["adam_eps"])
    history = []
    for step in range(settings["adam_quadratic_steps"] + 1):
        with torch.no_grad():
            gradient = mt @ parameter - gt
            value = (parameter * (mt @ parameter)).sum() / 2 - (parameter * gt).sum()
            history.append({"step": step, "j_from_statistics": float(value) + residual_square_mean / 2,
                            "gradient_frobenius": float(torch.linalg.vector_norm(gradient))})
        if step == settings["adam_quadratic_steps"]:
            break
        optimizer.zero_grad(set_to_none=True)
        parameter.grad = gradient
        optimizer.step()
    return parameter.detach().numpy().copy(), history


def smooth_diagnostics(base_logits, candidate_logits, labels, h, actual_delta):
    residuals = residual_targets(base_logits, labels)
    dz = np.asarray(candidate_logits, np.float64) - np.asarray(base_logits, np.float64)
    predicted = h @ actual_delta
    discrepancy = dz - predicted
    before_ce, before_brier = loss_rows(base_logits, labels)
    after_ce, after_brier = loss_rows(candidate_logits, labels)
    result = {"e_z_max_abs": float(np.abs(discrepancy).max()),
              "e_z_frobenius": float(np.linalg.norm(discrepancy)),
              "actual_delta_logits_frobenius": float(np.linalg.norm(dz)),
              "numeric_evidence_only_not_formal_fp_certificate": True}
    for objective, beta, change in (("ce", .5, after_ce - before_ce),
                                     ("brier", 2.5, after_brier - before_brier)):
        r = residuals[objective]
        linear = -float(np.sum(r * dz)) / len(h)
        curvature = beta * float(np.square(dz).sum()) / (2 * len(h))
        h_bound = -float(np.sum(r * predicted)) / len(h) + beta * float(np.square(predicted).sum()) / (2 * len(h))
        correction = (-float(np.sum(r * discrepancy)) + beta * float(np.sum(predicted * discrepancy)) +
                      beta * float(np.square(discrepancy).sum()) / 2) / len(h)
        actual_change = float(change.mean())
        result[objective] = {"beta": beta, "observed_loss_change": actual_change,
                             "actual_logits_bound": linear + curvature,
                             "head_only_bound": h_bound, "e_z_correction": correction,
                             "expansion_residual": linear + curvature - (h_bound + correction),
                             "bound_slack": linear + curvature - actual_change,
                             "numeric_bound_pass_1e_minus_10": actual_change <= linear + curvature + 1e-10}
    return result


def schur_pair(base: Tiny7, h: np.ndarray, relative_cutoff=1e-12):
    """Select using representations and weights only; labels are not an input."""
    gram = h.T @ h
    weights = head_matrix(base)
    candidates, best = [], None
    for neuron in range(32):
        keep = np.array([j for j in range(33) if j != neuron], dtype=np.int64)
        gss = gram[np.ix_(keep, keep)]
        gsp = gram[keep, neuron]
        eigenvalues, eigenvectors = np.linalg.eigh((gss + gss.T) / 2)
        largest = max(float(eigenvalues[-1]), 0.)
        active = eigenvalues > relative_cutoff * largest
        coefficients = eigenvectors[:, active] @ ((eigenvectors[:, active].T @ gsp) / eigenvalues[active])
        remaining = h[:, neuron] - h[:, keep] @ coefficients
        representation_sse = float(remaining @ remaining)
        predicted_logit_sse = representation_sse * float(weights[neuron] @ weights[neuron])
        item = {"neuron": neuron, "rank": int(active.sum()), "relative_cutoff": relative_cutoff,
                "largest_eigenvalue": largest, "representation_sse": representation_sse,
                "predicted_logit_sse": predicted_logit_sse,
                "coefficients": coefficients.tolist(), "retained_columns": keep.tolist()}
        candidates.append(item)
        if best is None or predicted_logit_sse < best["predicted_logit_sse"]:
            best = item
    neuron = best["neuron"]
    keep = np.array(best["retained_columns"], dtype=np.int64)
    coefficients = np.array(best["coefficients"], dtype=np.float64)
    outputs = {}
    for name, compensate in (("aspire_naive_neuron_drop", False), ("aspire_schur_absorption", True)):
        updated = weights.copy()
        if compensate:
            updated[keep] += coefficients[:, None] * weights[neuron][None, :]
        updated[neuron] = 0
        arrays = base.arrays()
        arrays["fc1.weight"][neuron] = 0
        arrays["fc1.bias"][neuron] = 0
        arrays["fc2.weight"] = updated[:-1].T.astype(np.float32)
        arrays["fc2.bias"] = updated[-1].astype(np.float32)
        outputs[name] = Tiny7().load_arrays(arrays)
    return outputs, {"selected_neuron": neuron, "selected": best, "all_neurons": candidates,
                     "labels_used": False, "both_arms_drop_same_neuron": True,
                     "architecture_width": 32, "bias_retained": True,
                     "new_behavior_programmed": False}


def prior_model(labels: np.ndarray) -> tuple[Tiny7, dict]:
    counts = np.bincount(labels, minlength=7).astype(np.float64)
    prior = (counts + .5) / (len(labels) + 7 * .5)
    arrays = {"fc1.weight": np.zeros((32, 24), np.float32),
              "fc1.bias": np.zeros(32, np.float32),
              "fc2.weight": np.zeros((7, 32), np.float32),
              "fc2.bias": np.log(prior).astype(np.float32)}
    return Tiny7().load_arrays(arrays), {"counts": counts.astype(np.int64).tolist(),
                                      "pseudo_count_per_class": .5, "prior_float64": prior.tolist(),
                                      "prediction_path": "actual F32 constant Tiny7 logits; F64 metric softmax"}


def train_model(model, xtrain, ytrain, xval, yval, settings, costs,
                objective="ce", head_only=False, include_parent=False, orders=None):
    with costs.measure("construction"):
        for name, parameter in model.named_parameters():
            parameter.requires_grad_(not head_only or name.startswith("fc2."))
        parameters = [p for p in model.parameters() if p.requires_grad]
        optimizer = torch.optim.AdamW(parameters, lr=settings["learning_rate"],
                                      weight_decay=settings["weight_decay"])
        xt = torch.from_numpy(np.ascontiguousarray(xtrain, dtype=np.float32))
        yt = torch.from_numpy(np.ascontiguousarray(ytrain, dtype=np.int64))
    history, best_state, stale, total_steps = [], None, 0, 0
    best_brier, best_epoch = math.inf, None
    with costs.measure("scoring"):
        initial_train = metrics(forward(model, xtrain), ytrain)
        initial_val = metrics(forward(model, xval), yval)
    history.append({"epoch": 0, "train": initial_train, "validation": initial_val,
                    "optimizer_steps": 0, "eligible_checkpoint": include_parent})
    if include_parent:
        best_state, best_brier, best_epoch = model.arrays(), initial_val["brier"], 0
    for epoch in range(1, settings["epochs_max"] + 1):
        with costs.measure("fitting"):
            model.train()
            order = orders[epoch - 1] if orders is not None else torch.randperm(len(xt))
            weighted_loss, max_grad = 0., 0.
            for start in range(0, len(order), settings["batch_size"]):
                indices = order[start:start + settings["batch_size"]]
                optimizer.zero_grad(set_to_none=True)
                logits = model(xt[indices])
                if objective == "ce":
                    loss = torch.nn.functional.cross_entropy(logits, yt[indices])
                elif objective == "brier":
                    target = torch.nn.functional.one_hot(yt[indices], 7).to(torch.float32)
                    loss = (logits.softmax(dim=1) - target).square().sum(dim=1).mean()
                else:
                    raise ValueError(objective)
                loss.backward()
                norm = torch.nn.utils.clip_grad_norm_(parameters, settings["clip_gradient_norm"],
                                                      error_if_nonfinite=True)
                optimizer.step()
                weighted_loss += float(loss.detach()) * len(indices)
                max_grad = max(max_grad, float(norm))
                total_steps += 1
        with costs.measure("scoring"):
            train_metrics = metrics(forward(model, xtrain), ytrain)
            val_metrics = metrics(forward(model, xval), yval)
        with costs.measure("selection"):
            improved = val_metrics["brier"] < best_brier - 1e-7
            if improved:
                best_state, best_brier, best_epoch = model.arrays(), val_metrics["brier"], epoch
                stale = 0
            else:
                stale += 1
            history.append({"epoch": epoch, "train": train_metrics, "validation": val_metrics,
                            "batch_loss_mean": weighted_loss / len(xt),
                            "max_preclip_gradient_norm": max_grad, "optimizer_steps": total_steps,
                            "selected_at_this_epoch": improved,
                            "permutation_sha256": sha256_bytes(order.numpy().astype("<i8").tobytes())})
        if stale >= settings["patience"]:
            break
    require(best_state is not None, "no finite training checkpoint selected")
    with costs.measure("construction"):
        model.load_arrays(best_state)
        for parameter in model.parameters():
            parameter.requires_grad_(True)
    return model, {"objective": objective, "head_only": head_only,
                   "epoch_zero_parent_eligible": include_parent, "selected_epoch": best_epoch,
                   "epochs_executed": history[-1]["epoch"], "optimizer_steps": total_steps,
                   "selected_validation_brier": best_brier, "history": history}


def relative_file_record(path: Path, root: Path):
    return {"path": str(path.relative_to(root)), "sha256": file_sha256(path),
            "bytes": path.stat().st_size}


def persist_candidate(name, candidate, base, xtrain, ytrain, xval, yval, h, base_logits,
                      folder, details, costs, quadratic=None):
    folder.mkdir(parents=True, exist_ok=True)
    with costs.measure("store"):
        tensor_receipt = save_tensors(folder / "model.safetensors", candidate.arrays(),
                                     {"arm": name, "replay": REPLAY_ID})
        arrays, _ = load_tensors(folder / "model.safetensors")
        reloaded = Tiny7().load_arrays(arrays)
        actual_delta = head_matrix(reloaded) - head_matrix(base)
        base_arrays = base.arrays()
        write_npz(folder / "actual_parameter_delta.npz", **{
            parameter: arrays[parameter].astype(np.float64) - base_arrays[parameter].astype(np.float64)
            for parameter in PARAMETER_NAMES}, actual_delta_w=actual_delta)
    with costs.measure("scoring"):
        train_logits = forward(reloaded, xtrain)
        validation_logits = forward(reloaded, xval)
        fit_metrics = {"train": metrics(train_logits, ytrain),
                       "validation": metrics(validation_logits, yval)}
    with costs.measure("diagnostics"):
        diagnostic = {"arm": name, "construction": details, "tensor_roundtrip": tensor_receipt,
                      "actual_head_delta_frobenius": float(np.linalg.norm(actual_delta)),
                      "actual_train_logit_drift_sse": float(np.square(train_logits.astype(np.float64) - base_logits).sum()),
                      "smooth_loss_bounds": smooth_diagnostics(base_logits, train_logits, ytrain, h, actual_delta)}
        if quadratic is not None:
            residual, ridge, eta, intended, m, g = quadratic
            actual_direction = actual_delta / eta
            diagnostic["same_j"] = {
                "eta": eta, "lambda": ridge, "fixed_baseline_residual": True,
                "j_intended_direction_direct": quadratic_objective(h, residual, intended, ridge),
                "j_actual_stored_direction_direct": quadratic_objective(h, residual, actual_direction, ridge),
                "j_zero": quadratic_objective(h, residual, np.zeros_like(intended), ridge),
                "actual_direction_stationarity_frobenius": float(np.linalg.norm(m @ actual_direction - g)),
                "intended_stationarity_frobenius": float(np.linalg.norm(m @ intended - g)),
                "storage_direction_error_frobenius": float(np.linalg.norm(actual_direction - intended))}
    with costs.measure("store"):
        write_json(folder / "FIT_METRICS.json", fit_metrics)
        write_json(folder / "DIAGNOSTICS.json", diagnostic)
    write_json(folder / "COSTS.json", costs.values)
    return {"arm": name, "eligible_for_selection": name not in EXCLUDED,
            "validation": fit_metrics["validation"], "train": fit_metrics["train"],
            "model_sha256": tensor_receipt["sha256"],
            "parameter_content_sha256": tensor_receipt["parameter_content_sha256"],
            "files": [relative_file_record(path, folder.parent.parent) for path in sorted(folder.iterdir())]}


def choose_candidate(records, protocol):
    by_name = {item["arm"]: item for item in records}
    parent = by_name["noop"]["validation"]
    chosen, best = "noop", parent["brier"]
    decisions = []
    for name in ARMS:
        score = by_name[name]["validation"]
        allowed = name not in EXCLUDED and name != "noop"
        ce_pass = score["ce"] <= parent["ce"]
        improved = score["brier"] < best - protocol["selection"]["minimum_improvement"]
        if allowed and ce_pass and improved:
            chosen, best = name, score["brier"]
        decisions.append({"arm": name, "eligible": allowed, "ce_not_worse_than_parent": ce_pass,
                          "brier": score["brier"], "selected_after_this_arm": chosen})
    return {"selected_arm": chosen, "decisions": decisions, "excluded_controls": sorted(EXCLUDED),
            "prior_is_reference_not_candidate": True, "test_used": False}


def run_seed(seed, folder, xtrain, ytrain, xval, yval, protocol, signature):
    folder.mkdir(parents=True, exist_ok=False)
    write_json(folder / "ATTEMPT_IDENTITY.json", {"seed": seed, "signature": signature})
    baseline_costs, shared_costs = Costs(), Costs()
    with baseline_costs.measure("construction"):
        torch.manual_seed(seed)
        baseline = Tiny7()
    baseline, baseline_history = train_model(
        baseline, xtrain, ytrain, xval, yval, protocol["baseline_training"], baseline_costs)
    with baseline_costs.measure("store"):
        save_tensors(folder / "baseline.safetensors", baseline.arrays(), {"seed": seed, "replay": REPLAY_ID})
        write_json(folder / "BASELINE_HISTORY.json", baseline_history)
    with shared_costs.measure("shared_features"):
        base_logits, hidden = forward(baseline, xtrain, hidden=True)
        h = np.column_stack((hidden.astype(np.float64), np.ones(len(hidden), dtype=np.float64)))
    edit = protocol["residual_edit"]
    ridge = edit["lambda"]
    with shared_costs.measure("shared_statistics"):
        residuals = residual_targets(base_logits, ytrain)
        m = h.T @ h / len(h) + ridge * np.eye(33)
        gs = {key: h.T @ residual / len(h) for key, residual in residuals.items()}
        gram_condition = float(np.linalg.cond(m))
    with shared_costs.measure("shared_epoch_permutations"):
        generator = torch.Generator(device="cpu").manual_seed(seed)
        orders = [torch.randperm(len(h), generator=generator)
                  for _ in range(protocol["continuation_training"]["epochs_max"])]
        order_hashes = [sha256_bytes(order.numpy().astype("<i8").tobytes()) for order in orders]
    with shared_costs.measure("store"):
        write_npz(folder / "TRAIN_REPRESENTATIONS.npz", hidden_f32=hidden, logits_f32=base_logits)
        write_npz(folder / "SHARED_STATISTICS.npz", m=m, ce_g=gs["ce"], brier_g=gs["brier"])
        write_json(folder / "SHARED_DETAILS.json", {"ridge": ridge, "condition_number": gram_condition,
                   "n": len(h), "features": 33, "bias_penalized": True, "epoch_permutation_sha256": order_hashes,
                   "rng": {"baseline": "torch global seed, original model initialization then randperm",
                           "continuation": "separate Torch generator seeded with model seed; identical orders for all arms",
                           "ce_random": seed + 11, "brier_random": seed + 13, "permuted_labels": seed + 17},
                   "rng_reproduction_of_lost_implementation_claimed": False})
    records, ridge_deltas = [], {}

    def persist(name, model, details, costs, quadratic=None):
        record = persist_candidate(name, model, baseline, xtrain, ytrain, xval, yval, h, base_logits,
                                   folder / "arms" / name, details, costs, quadratic)
        records.append(record)

    persist("noop", baseline, {"baseline_checkpoint": True}, Costs())
    costs = Costs()
    with costs.measure("construction"):
        prior, prior_details = prior_model(ytrain)
    persist("train_class_prior", prior, prior_details, costs)
    for objective in ("ce", "brier"):
        residual, g = residuals[objective], gs[objective]
        eta = edit[objective + "_eta"]
        costs = Costs()
        with costs.measure("construction"):
            direction = np.linalg.solve(m, g)
            candidate = apply_head_delta(baseline, direction, eta)
            ridge_deltas[objective] = head_matrix(candidate) - head_matrix(baseline)
        persist(objective + "_ridge", candidate, {"method": "float64 np.linalg.solve", "eta": eta},
                costs, (residual, ridge, eta, direction, m, g))
        costs = Costs()
        with costs.measure("construction"):
            direction, history = quadratic_adam(m, g, float(np.square(residual).sum() / len(h)), edit)
            candidate = apply_head_delta(baseline, direction, eta)
        persist(objective + "_same_j_adam1000", candidate,
                {"method": "Adam on fixed M D - G", "eta": eta, "quadratic_history": history},
                costs, (residual, ridge, eta, direction, m, g))
    costs = Costs()
    with costs.measure("construction"):
        permutation = np.random.default_rng(seed + 17).permutation(len(ytrain))
        permuted = residual_targets(base_logits, ytrain[permutation])["ce"]
        permuted_g = h.T @ permuted / len(h)
        direction = np.linalg.solve(m, permuted_g)
        candidate = apply_head_delta(baseline, direction, edit["ce_eta"])
    with costs.measure("store"):
        write_npz(folder / "PERMUTED_TRAIN_LABEL_ORDER.npz", permutation=permutation)
    persist("ce_permuted_labels", candidate, {"seed": seed + 17, "only_training_labels_permuted": True}, costs,
            (permuted, ridge, edit["ce_eta"], direction, m, permuted_g))
    for objective, offset in (("ce", 11), ("brier", 13)):
        costs = Costs()
        with costs.measure("construction"):
            target_norm = float(np.linalg.norm(ridge_deltas[objective]))
            delta = np.random.default_rng(seed + offset).normal(size=(33, 7))
            delta *= target_norm / np.linalg.norm(delta)
            candidate = apply_head_delta(baseline, delta, 1.)
            stored_norm = float(np.linalg.norm(head_matrix(candidate) - head_matrix(baseline)))
            eta = edit[objective + "_eta"]
        persist(objective + "_norm_matched_random", candidate,
                {"seed": seed + offset, "target_actual_ridge_delta_norm": target_norm,
                 "actual_random_delta_norm": stored_norm,
                 "absolute_norm_mismatch": abs(stored_norm - target_norm),
                 "f32_rounding_exact_norm_equality_claimed": False}, costs,
                (residuals[objective], ridge, eta, delta / eta, m, gs[objective]))
    for name in protocol["continuation_training"]["arms"]:
        costs = Costs()
        with costs.measure("construction"):
            candidate = clone_model(baseline)
        candidate, history = train_model(
            candidate, xtrain, ytrain, xval, yval, protocol["continuation_training"], costs,
            objective=name.split("_")[1], head_only=name.startswith("head_"),
            include_parent=True, orders=orders)
        persist(name, candidate, history, costs)
    with shared_costs.measure("shared_schur_geometry_and_construction"):
        schur_models, schur_details = schur_pair(baseline, h, 1e-12)
    for name, candidate in schur_models.items():
        persist(name, candidate, schur_details, Costs())
    require(tuple(record["arm"] for record in records) == ARMS, "arm order mismatch")
    with shared_costs.measure("selection"):
        selection = choose_candidate(records, protocol)
    with shared_costs.measure("store"):
        write_json(folder / "SELECTION.json", selection)
        write_json(folder / "BASELINE_COSTS.json", baseline_costs.values)
    write_json(folder / "SHARED_COSTS.json", shared_costs.values)
    frozen = {"seed": seed, "signature": signature, "candidate_order": list(ARMS),
              "candidates": records, "selection": selection, "test_scored": False,
              "files": [relative_file_record(path, folder) for path in sorted(folder.rglob("*")) if path.is_file()]}
    write_json(folder / "SEED_FROZEN.json", frozen)
    return frozen


def verify_files(root: Path, records: list[dict]):
    resolved_root = root.resolve()
    for item in records:
        path = root / item["path"]
        require(path.resolve().is_relative_to(resolved_root), "manifest path escapes output directory")
        require(path.is_file(), f"missing frozen file: {path}")
        require(path.stat().st_size == item["bytes"] and file_sha256(path) == item["sha256"],
                f"frozen file changed: {path}")


def identity_signature(protocol_path, data_path):
    return {"replay_source_sha256": file_sha256(Path(__file__)),
            "protocol_sha256": file_sha256(protocol_path), "data_sha256": file_sha256(data_path),
            "numpy": np.__version__, "torch": torch.__version__, "replay_id": REPLAY_ID}


def write_once_bytes(path: Path, data: bytes):
    if path.exists():
        require(path.read_bytes() == data, f"existing frozen input differs: {path}")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def run_fit(args):
    started_wall, started_cpu = time.perf_counter(), time.process_time()
    output = args.out
    output.mkdir(parents=True, exist_ok=True)
    protocol = load_protocol(args.protocol)
    signature = identity_signature(args.protocol, args.data)
    identity = {"signature": signature, "environment": environment_record(), "candidate_order": list(ARMS)}
    write_once_bytes(output / "RUN_IDENTITY.json", json_bytes(identity))
    if (output / "FROZEN.json").exists():
        frozen = validate_frozen(args)
        print(json.dumps({"status": "ALREADY_FROZEN", "selected": frozen["selected"]}), flush=True)
        return frozen
    shared_costs = Costs()
    with shared_costs.measure("shared_preprocessing"):
        x, y, anchors, indices = load_dataset(args.data, protocol)
        normalization = normalize_training(x, indices["train"])
        xtrain = normalize(x[indices["train"]], normalization)
        xval = normalize(x[indices["validation"]], normalization)
        ytrain, yval = y[indices["train"]], y[indices["validation"]]
    with shared_costs.measure("store"):
        write_once_bytes(output / "SOURCE" / "study_replay.py", Path(__file__).read_bytes())
        write_once_bytes(output / "SOURCE" / "PROTOCOL.json", args.protocol.read_bytes())
        for filename in ("dataset-contract.json", "price_year_gpu.py", "research_laya_price_year_gpu.py"):
            path = args.data.parent / filename
            if path.exists():
                write_once_bytes(output / "SOURCE" / filename, path.read_bytes())
        if (output / "normalization.safetensors").exists():
            previous, _ = load_tensors(output / "normalization.safetensors")
            require(all(previous[k].tobytes() == v.tobytes() for k, v in normalization.items()), "normalization changed")
        else:
            save_tensors(output / "normalization.safetensors", normalization, {"source": "training only"})
        if not (output / "SPLIT_INDICES.npz").exists():
            write_npz(output / "SPLIT_INDICES.npz", **indices)
        else:
            with np.load(output / "SPLIT_INDICES.npz", allow_pickle=False) as previous:
                require(all(np.array_equal(previous[k], v) for k, v in indices.items()), "split changed")
        audit = {"data_sha256": signature["data_sha256"], "counts": {k: len(v) for k, v in indices.items()},
                 "train_class_counts": np.bincount(ytrain, minlength=7).tolist(),
                 "validation_class_counts": np.bincount(yval, minlength=7).tolist(),
                 "test_labels_summarized": False, "test_previously_exposed": True,
                 "normalization": "Torch F32 training mean, sample std >=1e-3, clamp [-6,6]"}
        write_once_bytes(output / "DATA_AUDIT.json", json_bytes(audit))
    seeds = []
    for seed in protocol["seeds"]:
        seed_root = output / "seeds" / str(seed)
        seed_root.mkdir(parents=True, exist_ok=True)
        completed = sorted(seed_root.glob("attempt_*/SEED_FROZEN.json"))
        if completed:
            require(len(completed) == 1, "multiple completed seed attempts require explicit audit")
            path = completed[0]
            frozen_seed = read_json(path)
            require(frozen_seed["signature"] == signature, "seed signature mismatch")
            verify_files(path.parent, frozen_seed["files"])
            folder = path.parent
        else:
            attempt = len(list(seed_root.glob("attempt_*"))) + 1
            folder = seed_root / f"attempt_{attempt:03d}"
            print(json.dumps({"event": "FIT_SEED_START", "seed": seed, "attempt": attempt}), flush=True)
            frozen_seed = run_seed(seed, folder, xtrain, ytrain, xval, yval, protocol, signature)
        seeds.append({"seed": seed, "path": str(folder.relative_to(output)),
                      "seed_manifest_sha256": file_sha256(folder / "SEED_FROZEN.json"),
                      "selected": frozen_seed["selection"]["selected_arm"]})
        print(json.dumps({"event": "SEED_FROZEN", **seeds[-1]}), flush=True)
    invocation = len(list(output.glob("FIT_INVOCATION_COSTS_*.json"))) + 1
    write_json(output / f"FIT_INVOCATION_COSTS_{invocation:03d}.json", {
        "shared_scopes": shared_costs.values,
        "whole_invocation_wall_seconds": time.perf_counter() - started_wall,
        "whole_invocation_cpu_seconds": time.process_time() - started_cpu,
        "whole_invocation_contains_arm_costs_not_additive": True,
        "unscoped_or_failed_attempt_time_not_reconstructed": True,
        "agent_inference_cost": None})
    shared_files = [relative_file_record(path, output) for path in sorted(output.rglob("*"))
                    if path.is_file() and path.name != "FROZEN.json" and not path.name.endswith(".writing")]
    frozen = {"schema": "hepta.tiny7.independent-replay.frozen.v1", "signature": signature,
              "test_previously_exposed": True, "test_scored_in_this_replay": False,
              "seeds": seeds, "selected": {str(seed["seed"]): seed["selected"] for seed in seeds},
              "candidate_order": list(ARMS), "shared_files": shared_files,
              "all_three_seeds_and_45_candidates_frozen_before_test": True,
              "excluded_controls": sorted(EXCLUDED), "original_source_restored": False}
    write_json(output / "FROZEN.json", frozen)
    validate_frozen(args)
    print(json.dumps({"event": "ALL_CANDIDATES_FROZEN", "sha256": file_sha256(output / "FROZEN.json"),
                      "selected": frozen["selected"]}), flush=True)
    return frozen


def validate_frozen(args):
    frozen = read_json(args.out / "FROZEN.json")
    protocol = load_protocol(args.protocol)
    require(frozen["signature"] == identity_signature(args.protocol, args.data), "frozen experiment identity changed")
    require([item["seed"] for item in frozen["seeds"]] == protocol["seeds"], "not all seeds frozen")
    require(tuple(frozen["candidate_order"]) == ARMS, "frozen candidate order changed")
    verify_files(args.out, frozen["shared_files"])
    for entry in frozen["seeds"]:
        folder = args.out / entry["path"]
        path = folder / "SEED_FROZEN.json"
        require(file_sha256(path) == entry["seed_manifest_sha256"], "seed manifest changed")
        seed_frozen = read_json(path)
        require(tuple(item["arm"] for item in seed_frozen["candidates"]) == ARMS, "missing candidate")
        require(seed_frozen["signature"] == frozen["signature"], "candidate source differs")
        verify_files(folder, seed_frozen["files"])
        require(choose_candidate(seed_frozen["candidates"], protocol) == seed_frozen["selection"],
                "validation selection does not reproduce")
        require(seed_frozen["selection"]["selected_arm"] == entry["selected"], "selection changed")
    return frozen


def run_evaluate(args):
    frozen = validate_frozen(args)
    protocol = load_protocol(args.protocol)
    evaluation = args.out / "evaluation"
    if (evaluation / "EVALUATION_COMPLETE.json").exists():
        completed = read_json(evaluation / "EVALUATION_COMPLETE.json")
        require(completed["frozen_sha256"] == file_sha256(args.out / "FROZEN.json"), "evaluation parent changed")
        verify_files(evaluation, completed["files"])
        print(json.dumps({"status": "ALREADY_EVALUATED"}), flush=True)
        return read_json(evaluation / "SUMMARY.json")
    evaluation.mkdir(parents=True, exist_ok=True)
    shared_costs = Costs()
    with shared_costs.measure("shared_preprocessing"):
        x, y, anchors, indices = load_dataset(args.data, protocol)
        normalization, _ = load_tensors(args.out / "normalization.safetensors")
        test_indices = indices["test"]
        xtest = normalize(x[test_indices], normalization)
        ytest, test_anchors = y[test_indices], anchors[test_indices]
    with shared_costs.measure("store"):
        labels_path = evaluation / "PRIVATE_TEST_IDENTITIES.npz"
        if not labels_path.exists():
            write_npz(labels_path, labels=ytest, anchors=test_anchors, indices=test_indices)
        else:
            with np.load(labels_path, allow_pickle=False) as previous:
                require(np.array_equal(previous["labels"], ytest) and
                        np.array_equal(previous["anchors"], test_anchors) and
                        np.array_equal(previous["indices"], test_indices), "stored test identities changed")
    summaries = []
    for seed_entry in frozen["seeds"]:
        seed = seed_entry["seed"]
        model_folder = args.out / seed_entry["path"]
        logits_by_arm, results = {}, []
        for name in ARMS:
            folder = evaluation / str(seed) / name
            folder.mkdir(parents=True, exist_ok=True)
            complete_path = folder / "ARM_COMPLETE.json"
            candidate_path = model_folder / "arms" / name / "model.safetensors"
            candidate_sha = file_sha256(candidate_path)
            if complete_path.exists():
                record = read_json(complete_path)
                require(record["frozen_sha256"] == file_sha256(args.out / "FROZEN.json"), "evaluation freeze changed")
                require(record["model_sha256"] == candidate_sha, "evaluated candidate changed")
                require(record["test_identities_sha256"] == file_sha256(labels_path), "test identities changed")
                verify_files(folder, record["files"])
                with np.load(folder / "PRIVATE_LOGITS.npz", allow_pickle=False) as saved:
                    logits = saved["logits"].copy()
            else:
                costs = Costs()
                with costs.measure("construction"):
                    arrays, _ = load_tensors(candidate_path)
                    model = Tiny7().load_arrays(arrays)
                with costs.measure("scoring"):
                    logits = forward(model, xtest)
                    scores = metrics(logits, ytest)
                with costs.measure("store"):
                    write_npz(folder / "PRIVATE_LOGITS.npz", logits=logits.astype(np.float32))
                    with np.load(folder / "PRIVATE_LOGITS.npz", allow_pickle=False) as saved:
                        require(saved.files == ["logits"] and saved["logits"].dtype == np.float32 and
                                saved["logits"].tobytes() == logits.tobytes(), "logit storage changed F32 bits")
                    write_json(folder / "METRICS.json", scores)
                write_json(folder / "COSTS.json", costs.values)
                record = {"seed": seed, "arm": name, "model_sha256": candidate_sha,
                          "test_identities_sha256": file_sha256(labels_path),
                          "frozen_sha256": file_sha256(args.out / "FROZEN.json"),
                          "files": [relative_file_record(p, folder) for p in sorted(folder.iterdir())
                                    if p.is_file() and p.name != "ARM_COMPLETE.json"]}
                write_json(complete_path, record)
            require(logits.dtype == np.float32 and logits.shape == (len(ytest), 7), "invalid stored logits")
            logits_by_arm[name] = logits
            with shared_costs.measure("saved_logit_metrics_and_pairing"):
                scores = metrics(logits, ytest)
                saved_scores = read_json(folder / "METRICS.json")
                require(scores == saved_scores, "metrics fail exact same-environment recomputation")
                pairing = paired_rows(logits, logits_by_arm["noop"], ytest, test_anchors)
            results.append({"arm": name, "metrics": scores, "paired_vs_noop": pairing,
                            "eligible_for_selection": name not in EXCLUDED,
                            "selected_before_test": name == seed_entry["selected"]})
            print(json.dumps({"event": "TEST_ARM_SCORED", "seed": seed, "arm": name,
                              "brier": scores["brier"], "ce": scores["ce"]}), flush=True)
        with shared_costs.measure("saved_logit_metrics_and_pairing"):
            for item in results:
                item["paired_vs_train_prior"] = paired_rows(logits_by_arm[item["arm"]],
                    logits_by_arm["train_class_prior"], ytest, test_anchors)
        summaries.append({"seed": seed, "selected_arm": seed_entry["selected"], "arms": results})
    summary = {"replay_id": REPLAY_ID, "frozen_sha256": file_sha256(args.out / "FROZEN.json"),
               "seeds": summaries, "rows_per_seed": len(ytest), "independent_market_row_count": len(ytest),
               "seeds_are_training_replicates_on_same_test_rows": True,
               "test_previously_exposed": True, "new_future_holdout": False,
               "selected_pool_excludes": sorted(EXCLUDED), "no_selection_after_test": True,
               "metric_note": "F64 statistics on real F32 logits; not original Torch F32 metric bitwise parity",
               "numeric_smooth_bounds_are_not_formal_fp_certificates": True,
               "source_reconstructed_exactly": False, "old_logs_reconstructed": False,
               "production_adoption": False, "trading_return_evaluated": False, "agent_inference_cost": None}
    with shared_costs.measure("store"):
        write_json(evaluation / "SUMMARY.json", summary)
    write_json(evaluation / "SHARED_COSTS.json", shared_costs.values)
    completed = {"frozen_sha256": file_sha256(args.out / "FROZEN.json"),
                 "files": [relative_file_record(p, evaluation) for p in sorted(evaluation.rglob("*"))
                           if p.is_file() and p.name != "EVALUATION_COMPLETE.json"]}
    write_json(evaluation / "EVALUATION_COMPLETE.json", completed)
    return summary


def run_qualifications(args):
    protocol = load_protocol(args.protocol)
    root = args.out
    root.mkdir(parents=True, exist_ok=True)
    attempt = root / f"qualification_{len(list(root.glob('qualification_*'))) + 1:03d}"
    attempt.mkdir()
    tests = []

    def check(name, condition, evidence=None):
        require(bool(condition), f"qualification failed: {name}")
        tests.append({"name": name, "pass": True, "evidence": evidence})

    rng = np.random.default_rng(731)
    z = rng.normal(size=(19, 7))
    labels = rng.integers(0, 7, size=19)
    targets = residual_targets(z, labels)
    for name in ("ce", "brier"):
        logits = torch.tensor(z, dtype=torch.float64, requires_grad=True)
        yt = torch.from_numpy(labels)
        if name == "ce":
            loss = torch.nn.functional.cross_entropy(logits, yt)
        else:
            loss = (logits.softmax(1) - torch.nn.functional.one_hot(yt, 7)).square().sum(1).mean()
        loss.backward()
        error = float(np.abs(logits.grad.numpy() + targets[name] / len(z)).max())
        check(name + "_negative_logit_gradient", error < 1e-14, {"max_abs_error": error})
    h = np.column_stack((rng.normal(size=(80, 32)), np.ones(80)))
    r = rng.normal(size=(80, 7))
    ridge = protocol["residual_edit"]["lambda"]
    m, g = h.T @ h / len(h) + ridge * np.eye(33), h.T @ r / len(h)
    optimum = np.linalg.solve(m, g)
    check("ridge_normal_equations", np.linalg.norm(m @ optimum - g) < 1e-12)
    parameter = torch.tensor(rng.normal(size=(33, 7)), dtype=torch.float64, requires_grad=True)
    objective = (torch.from_numpy(h) @ parameter - torch.from_numpy(r)).square().sum() / (2 * len(h))
    objective = objective + ridge * parameter.square().sum() / 2
    objective.backward()
    gradient_error = float(np.abs(parameter.grad.numpy() - (m @ parameter.detach().numpy() - g)).max())
    check("same_j_gradient", gradient_error < 1e-12, {"max_abs_error": gradient_error})
    adam, _ = quadratic_adam(m, g, float(np.square(r).sum() / len(h)), protocol["residual_edit"])
    jo, ja, jz = [quadratic_objective(h, r, d, ridge) for d in (optimum, adam, np.zeros_like(optimum))]
    check("same_j_solver_comparison", jo <= ja + 1e-12 and ja < jz,
          {"ridge_j": jo, "adam_j": ja, "zero_j": jz})
    torch.manual_seed(89)
    model = Tiny7()
    receipt = save_tensors(attempt / "roundtrip.safetensors", model.arrays(), {"synthetic": True})
    loaded, _ = load_tensors(attempt / "roundtrip.safetensors")
    check("safetensors_f32_bitwise", all(loaded[k].tobytes() == v.tobytes() for k, v in model.arrays().items()), receipt)
    refused = False
    try:
        save_tensors(attempt / "invalid.safetensors", {"bad": np.array([np.nan], np.float32)})
    except RuntimeError:
        refused = True
    check("nonfinite_tensor_rejected", refused)
    xs = rng.normal(size=(96, 24)).astype(np.float32)
    ys = rng.integers(0, 7, size=96)
    with torch.no_grad():
        model.fc1.weight[1].copy_(model.fc1.weight[0])
        model.fc1.bias[1].copy_(model.fc1.bias[0])
    zb, hidden = forward(model, xs, hidden=True)
    hs = np.column_stack((hidden.astype(np.float64), np.ones(len(xs))))
    candidate = apply_head_delta(model, rng.normal(size=(33, 7)) * .001, 1.)
    zc = forward(candidate, xs)
    bounds = smooth_diagnostics(zb, zc, ys, hs, head_matrix(candidate) - head_matrix(model))
    check("actual_f32_logit_smooth_bounds", all(bounds[key]["numeric_bound_pass_1e_minus_10"] for key in ("ce", "brier")), bounds)
    check("e_z_expansion_identity", all(abs(bounds[key]["expansion_residual"]) < 1e-12 for key in ("ce", "brier")))
    schur, details = schur_pair(model, hs)
    naive_error = float(np.square(forward(schur["aspire_naive_neuron_drop"], xs).astype(np.float64) - zb).sum())
    absorbed_error = float(np.square(forward(schur["aspire_schur_absorption"], xs).astype(np.float64) - zb).sum())
    check("schur_absorbs_duplicate_hidden_unit", details["selected_neuron"] in (0, 1) and absorbed_error < naive_error * 1e-6,
          {"selected_neuron": details["selected_neuron"], "naive_sse": naive_error, "absorbed_sse": absorbed_error})
    extreme = np.full((2, 7), -10000., np.float32)
    extreme[:, 0] = 10000
    extreme_metrics = metrics(extreme, np.array([0, 1]))
    check("stable_metric_extreme_logits", math.isfinite(extreme_metrics["ce"]) and
          extreme_metrics["correct"] == 1 and sum(map(sum, extreme_metrics["confusion"])) == 2)
    anchors = np.arange(96, dtype=np.int64) * 300000 + 1760000000000
    pairing = paired_rows(zb, zb, ys, anchors)
    check("paired_noop_identity", pairing["wrong_to_correct"] == pairing["correct_to_wrong"] == 0 and
          pairing["mean_brier_delta"] == 0 and sum(b["brier_delta_sum"] for b in pairing["daily_blocks"]) == 0)
    tamper = attempt / "tamper_check.txt"
    tamper.write_bytes(b"original")
    record = relative_file_record(tamper, attempt)
    tamper.write_bytes(b"changed!")
    refused = False
    try:
        verify_files(attempt, [record])
    except RuntimeError:
        refused = True
    check("frozen_manifest_tamper_rejected", refused)
    synthetic_signature = {"synthetic_qualification_only": True,
                           "source_sha256": file_sha256(Path(__file__)), "data": "seed731 Gaussian"}
    smoke = run_seed(8675309, attempt / "synthetic_15_arm_smoke", xs[:64], ys[:64], xs[64:], ys[64:],
                     protocol, synthetic_signature)
    check("synthetic_all_fifteen_arms_frozen", tuple(x["arm"] for x in smoke["candidates"]) == ARMS and not smoke["test_scored"])
    baseline_arrays, _ = load_tensors(attempt / "synthetic_15_arm_smoke" / "baseline.safetensors")
    head_unchanged = True
    first_orders = []
    for name in ("head_ce", "head_brier", "full_ce", "full_brier"):
        folder = attempt / "synthetic_15_arm_smoke" / "arms" / name
        arrays, _ = load_tensors(folder / "model.safetensors")
        if name.startswith("head_"):
            head_unchanged &= all(arrays[key].tobytes() == baseline_arrays[key].tobytes()
                                  for key in ("fc1.weight", "fc1.bias"))
        detail = read_json(folder / "DIAGNOSTICS.json")["construction"]
        require(detail["epoch_zero_parent_eligible"], "continuation parent not eligible")
        first_orders.append(detail["history"][1]["permutation_sha256"])
    check("head_continuation_body_bitwise_frozen", head_unchanged)
    check("continuations_share_epoch_permutation", len(set(first_orders)) == 1)
    report = {"replay_id": REPLAY_ID, "source_sha256": file_sha256(Path(__file__)),
              "protocol_sha256": file_sha256(args.protocol), "tests": tests,
              "passed": len(tests), "real_dataset_fit_executed": False,
              "synthetic_only": True, "environment": environment_record()}
    write_json(attempt / "QUALIFICATION.json", report)
    write_json(root / "LATEST_QUALIFICATION.json", {"path": str(attempt), **report})
    print(json.dumps({"status": "QUALIFIED_SYNTHETIC_ONLY", "passed": len(tests), "path": str(attempt)}), flush=True)
    return report


def run_audit(args):
    protocol = load_protocol(args.protocol)
    x, y, anchors, indices = load_dataset(args.data, protocol)
    normalization = normalize_training(x, indices["train"])
    report = {"data_sha256": file_sha256(args.data), "protocol_sha256": file_sha256(args.protocol),
              "source_sha256": file_sha256(Path(__file__)), "rows": len(y), "features": x.shape[1],
              "counts": {name: len(index) for name, index in indices.items()},
              "train_class_counts": np.bincount(y[indices["train"]], minlength=7).tolist(),
              "validation_class_counts": np.bincount(y[indices["validation"]], minlength=7).tolist(),
              "normalization_mean_sha256": sha256_bytes(normalization["mean"].tobytes()),
              "normalization_std_sha256": sha256_bytes(normalization["std"].tobytes()),
              "normalization_min_std": float(normalization["std"].min()),
              "test_labels_summarized": False, "model_forward_calls": 0,
              "optimizer_steps": 0, "historical_test_already_exposed": True}
    write_json(args.out / "DATA_AUDIT.json", report)
    print(json.dumps(report), flush=True)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fit", "evaluate", "all", "qualify", "audit"))
    parser.add_argument("--protocol", type=Path, default=Path(__file__).resolve().parent / "PROTOCOL.json")
    parser.add_argument("--data", type=Path, default=Path("/tmp/bbec3217471b-data/features-targets.npz"))
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    if args.out is None:
        dirname = {"qualify": "replay_qualification", "audit": "replay_data_audit"}.get(args.command, "replay_output")
        args.out = Path(__file__).resolve().parent / dirname
    args.out = args.out.resolve()
    args.protocol = args.protocol.resolve()
    args.data = args.data.resolve()
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    torch.use_deterministic_algorithms(True)
    if args.command == "qualify":
        return run_qualifications(args)
    if args.command == "audit":
        return run_audit(args)
    if args.command in ("fit", "all"):
        run_fit(args)
    if args.command in ("evaluate", "all"):
        return run_evaluate(args)


if __name__ == "__main__":
    main()
