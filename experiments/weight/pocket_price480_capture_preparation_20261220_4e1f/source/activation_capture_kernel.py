"""PREPARE ONLY: bounded activation capture from an ALREADY VERIFIED loaded cell.
This is a callable worker kernel, not permission to load or start the model.
The external owner must verify exact source/runtime/base/safetensors/input pins,
admit the GPU slot and install a hard process deadline before calling it.
No optimizer, backward, candidate edit, native proposal, promotion or network.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

SCHEMA = "wsp.laya.price480.activation_capture.v1"
EXPECTED_CANDIDATE = "8fe51f354c8a75001b0948c3588cab7d62dcb54c90f932f32e7bf9eb1505bf5a"
EXPECTED_ADAPTER_SHA256 = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
EXPECTED_BASE_ID = "24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7"
EXPECTED_JOB_SHA256 = "6aa613e66402422a3a3e8061d5d4b64543579e4823518dd39cccd2d39131b5a5"
EXPECTED_FACTORS = {
  "model.act_head.2.A": {
    "shape": [
      1,
      64
    ],
    "bytes": 256,
    "sha256": "cd44e16092a00abfefd88451f0ac33492eeb9b7135c6ffe549833c9726878999",
    "dtype": "float32"
  },
  "model.act_head.2.B": {
    "shape": [
      2,
      1
    ],
    "bytes": 8,
    "sha256": "21f3e60d588f19467fdade8d513fff9ceb9403d1837c3cf919c3d3959b0dbc4f",
    "dtype": "float32"
  },
  "model.scorer.1.A": {
    "shape": [
      2,
      768
    ],
    "bytes": 6144,
    "sha256": "0df83a748ddb2bb16c70f77b293f2977a3c0d984c843f8a70c2bfbfc15dc8607",
    "dtype": "float32"
  },
  "model.scorer.1.B": {
    "shape": [
      4,
      2
    ],
    "bytes": 32,
    "sha256": "8d94f739bb987cbe39966e4ffd75084245a97b2ea6ce7d06f1987bfcb3f13832",
    "dtype": "float32"
  },
  "model.scorer.3.A": {
    "shape": [
      1,
      768
    ],
    "bytes": 3072,
    "sha256": "0fd9497da3a574aad9b97d5527487f9d9a07f4339433961c24cff033657bd595",
    "dtype": "float32"
  },
  "model.scorer.3.B": {
    "shape": [
      1,
      1
    ],
    "bytes": 4,
    "sha256": "7017ca1b53a4f2036ae5da8e9bf7a46245097e8cfac0b9db83da539aca048370",
    "dtype": "float32"
  }
}
MAX_CONTENT = 40 * 1024**2
MAX_CONTROL = 2 * 1024**2
MAX_FILE = 1024**2
INPUT_KEYS = ("input_ids", "attention_mask", "marker_pos", "marker_mask", "qtype")
HOOKS = {"scorer1_input": ("scorer.1", (1, 7, 768)),
         "scorer3_input": ("scorer.3", (1, 7, 768)),
         "act_input": ("act_head", (1, 772)),
         "act2_input": ("act_head.2", (1, 256))}


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Evidence:
    def __init__(self, directory):
        self.root = Path(directory)
        need(self.root.is_absolute(), "ABSOLUTE_OUTPUT_REQUIRED")
        need(self.root.parent.resolve(strict=True) == self.root.parent, "OUTPUT_PARENT_ALIAS")
        self.root.mkdir(mode=0o700)
        self.bytes = 0
        self.control_bytes = 0
        self.records = []

    def write(self, name, raw, *, control=False):
        need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_.-]+", name), "OUTPUT_NAME")
        need(type(raw) is bytes and len(raw) <= MAX_FILE, "FILE_BYTE_CAP")
        total = self.control_bytes if control else self.bytes
        cap = MAX_CONTROL if control else MAX_CONTENT
        need(total + len(raw) <= cap, "TOTAL_BYTE_CAP")
        # Claim the whole planned write first; partial writes do not free budget.
        if control:
            self.control_bytes += len(raw)
        else:
            self.bytes += len(raw)
        path = self.root / name
        with path.open("xb") as stream:
            view = memoryview(raw)
            while view:
                count = stream.write(view)
                need(type(count) is int and count > 0, "SHORT_WRITE")
                view = view[count:]
            stream.flush()
            os.fsync(stream.fileno())
        restored = path.read_bytes()
        need(restored == raw, "BYTE_READBACK")
        path.chmod(0o400)
        receipt = {"name": name, "bytes": len(raw), "sha256": sha(raw)}
        self.records.append(receipt)
        return receipt


def capture_loaded_cell(cell, batches, binding, output_directory):
    """Exactly 480 previously exposed PRICE entries, batch size 1, fixed order.

    batches: list of {"kind", "row_id", "input_id", "target_class",
                      "parent_correct", "frozen_parent_probs", "batch"}.
    batch is the exact original dataset.encode_rows output, already on device.
    Binding rows/factor hashes must come from the external immutable input
    manifest, not be inferred from this capture's outputs.
    """
    import torch
    need(sys.byteorder == "little", "LITTLE_ENDIAN_PROFILE_REQUIRED")
    need(torch.version.hip and torch.cuda.is_available(), "EXISTING_ROCM_REQUIRED")
    need(str(getattr(torch.cuda.get_device_properties(0), "gcnArchName", "")).startswith("gfx1150"),
         "POCKET4_PROFILE_REQUIRED")
    need(binding.get("candidate_id") == EXPECTED_CANDIDATE and
         binding.get("adapter_sha256") == EXPECTED_ADAPTER_SHA256 and
         binding.get("base_id") == EXPECTED_BASE_ID and
         binding.get("job_sha256") == EXPECTED_JOB_SHA256, "FROZEN_BINDING")
    need(cell.base_id == EXPECTED_BASE_ID, "LOADED_BASE_ID")
    need(not cell.training and not any(module.training for module in cell.modules()), "EVAL_ONLY")
    need(type(batches) is list and len(batches) == 480, "EXACT_480_BATCHES")
    expected_rows = binding["ordered_rows"]
    need(type(expected_rows) is list and len(expected_rows) == 480, "ORDER_MANIFEST")
    observed_rows = [{"kind": e["kind"], "row_id": e["row_id"], "input_id": e["input_id"]}
                     for e in batches]
    need(observed_rows == expected_rows, "EXACT_ORDER_OR_INPUT_CHANGED")
    need([e["kind"] for e in batches] == ["PRICE"] * 480, "ROLE_ORDER")
    need(all(e.get("parent_correct") is None and e.get("frozen_parent_probs") is None for e in batches),
         "PARENT_LABELS_UNAVAILABLE_NOT_COMPUTED")
    for kind in ("PRICE", "ACT"):
        ids = [e["row_id"] for e in batches if e["kind"] == kind]
        need(len(ids) == len(set(ids)), "DUPLICATE_ROLE_ROW")
    for row in observed_rows:
        need(all(type(row[k]) is str and re.fullmatch(r"[0-9a-f]{64}", row[k])
                 for k in ("row_id", "input_id")), "ROW_IDENTITY")
    need(type(binding.get("immutable_input_manifest_sha256")) is str and
         re.fullmatch(r"[0-9a-f]{64}", binding["immutable_input_manifest_sha256"]),
         "INPUT_MANIFEST_REQUIRED")
    def raw_tensor(t):
        value = t.detach().cpu().contiguous()
        return value.view(torch.uint8).reshape(-1).numpy().tobytes()
    trainable = {name: p for name, p in cell.named_parameters() if p.requires_grad}
    expected_factors = binding["factor_words"]
    need(expected_factors == EXPECTED_FACTORS, "FROZEN_FACTOR_MANIFEST")
    need(set(trainable) == set(expected_factors), "FACTOR_MASK")
    original_factors = {}
    for name, tensor in trainable.items():
        raw = raw_tensor(tensor)
        need(tensor.dtype == torch.float32 and
             list(tensor.shape) == expected_factors[name]["shape"] and
             len(raw) == expected_factors[name]["bytes"] and
             sha(raw) == expected_factors[name]["sha256"], "LOADED_FACTOR_WORDS")
        original_factors[name] = raw
    cell.assert_frozen()
    rng_cpu = raw_tensor(torch.get_rng_state())
    rng_gpu = raw_tensor(torch.cuda.get_rng_state(0))
    evidence = Evidence(output_directory)
    started = returned = completed = 0
    evidence.write("STARTED.json", canonical({"schema": SCHEMA, "binding": binding,
                   "model_forward_limit": 480, "model_forwards_started": 0,
                   "training_steps": 0, "parameter_writes": 0}), control=True)
    try:
        for index, entry in enumerate(batches):
            batch = entry["batch"]
            need(type(batch) is dict and tuple(batch) == INPUT_KEYS, "ENCODING_INTERFACE")
            need(all(torch.is_tensor(t) and t.device == next(cell.parameters()).device
                     for t in batch.values()), "INPUT_DEVICE")
            need(tuple(batch["input_ids"].shape)[0:1] == (1,) and
                 batch["input_ids"].ndim == 2 and 1 <= batch["input_ids"].shape[1] <= 1024,
                 "TOKEN_SHAPE")
            need(tuple(batch["attention_mask"].shape) == tuple(batch["input_ids"].shape) and
                 tuple(batch["marker_pos"].shape) == (1, 7) and
                 tuple(batch["marker_mask"].shape) == (1, 7) and
                 bool(batch["marker_mask"].all()) and tuple(batch["qtype"].shape) == (1,),
                 "MARKER_OR_MASK")
            need(all(batch[k].dtype == (torch.bool if k == "marker_mask" else torch.int64)
                     for k in INPUT_KEYS), "INPUT_DTYPES")
            need(bool((batch["attention_mask"] == 1).all()) and int(batch["qtype"][0]) == 0,
                 "BATCH1_RAW_CHOICE_PROFILE")
            need(type(entry["target_class"]) is int and 0 <= entry["target_class"] < 7,
                 "TARGET_CLASS")
            captured = {}
            handles = []
            try:
                for label, (path, shape) in HOOKS.items():
                    module = cell.model.get_submodule(path)
                    need(not module._forward_pre_hooks and not module._forward_hooks,
                         "UNEXPECTED_EXISTING_HOOK")
                    def hook(_module, args, label=label, shape=shape):
                        need(label not in captured and len(args) == 1, "HOOK_MULTIPLICITY")
                        tensor = args[0]
                        need(tuple(tensor.shape) == shape and tensor.dtype == torch.float32,
                             "ACTIVATION_PROFILE")
                        captured[label] = tensor.detach().clone()
                    handles.append(module.register_forward_pre_hook(hook))
                started += 1
                with torch.no_grad():
                    price, action = cell(**batch)
                    returned += 1
                    need(tuple(price.shape) == (1, 7) and tuple(action.shape) == (1, 2)
                         and price.dtype == action.dtype == torch.float32, "OUTPUT_PROFILE")
                    raw_probs = price.softmax(-1)
            finally:
                for handle in handles:
                    handle.remove()
            need(set(captured) == set(HOOKS), "MISSING_CAPTURE")
            tensors = {**{"input_" + k: t for k, t in batch.items()}, **captured,
                       "price_logits": price, "action_logits": action, "raw_price_probs": raw_probs}
            records = {}
            for name, tensor in tensors.items():
                if tensor.is_floating_point():
                    need(bool(torch.isfinite(tensor).all()), "NONFINITE_TRACE")
                record = evidence.write("%03d_%s.bin" % (index, name), raw_tensor(tensor))
                records[name] = {**record, "dtype": str(tensor.dtype),
                                 "shape": list(tensor.shape), "byte_order": "little"}
            metadata = {k: entry[k] for k in ("kind", "row_id", "input_id", "target_class",
                                             "parent_correct", "frozen_parent_probs")}
            metadata.update(index=index, tensors=records, batch_rows=1,
                            forward_mode="EVAL_NO_GRAD", profile=SCHEMA,
                            historical_pair_grad_mode_replay_claimed=False,
                            parent_prediction_status="UNAVAILABLE_NOT_COMPUTED",
                            current_forward_candidate_id=EXPECTED_CANDIDATE,
                            cross_run_bitwise_output_identity_claimed=False)
            metadata_bytes = canonical(metadata)
            need(len(metadata_bytes) <= 8192, "ROW_RECEIPT_BYTE_CAP")
            evidence.write("%03d_receipt.json" % index, metadata_bytes)
            completed += 1
        for name, tensor in trainable.items():
            need(raw_tensor(tensor) == original_factors[name], "FACTOR_CHANGED")
        cell.assert_frozen()
        need(raw_tensor(torch.get_rng_state()) == rng_cpu and
             raw_tensor(torch.cuda.get_rng_state(0)) == rng_gpu, "RNG_CHANGED")
        need(started == returned == completed == 480, "COUNT_MISMATCH")
        manifest = {"schema": SCHEMA, "status": "CAPTURE_COMPLETE_NOT_REPAIR",
                    "model_forwards_started": started, "model_forwards_returned": returned,
                    "complete_row_receipts": completed, "records": evidence.records[:],
                    "content_bytes": evidence.bytes, "training_steps": 0, "parameter_writes": 0,
                    "new_candidates": 0, "heldout_quality_claimed": False}
        receipt = evidence.write("MANIFEST.json", canonical(manifest), control=True)
        evidence.write("COMPLETE.json", canonical({"schema": SCHEMA, "manifest": receipt,
                       "model_forwards": 480, "training_steps": 0}), control=True)
        return manifest
    except BaseException as error:
        failure = {"schema": SCHEMA, "status": "INCOMPLETE_NO_RETRY",
                   "exception_type": type(error).__name__, "exception": str(error)[:4096],
                   "model_forwards_started": started, "model_forwards_returned": returned,
                   "complete_row_receipts": completed, "records": evidence.records[:],
                   "content_bytes_claimed": evidence.bytes, "training_steps": 0,
                   "new_candidates": 0}
        try:
            evidence.write("FAILURE.json", canonical(failure), control=True)
        except BaseException:
            pass  # original exception remains; partial files are retained
        raise
