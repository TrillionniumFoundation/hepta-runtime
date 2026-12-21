"""SOURCE_ONLY hooks for a future explicitly admitted Pocket4 capture.

No forward is called here. The outer producer must bind actual model/base/code,
input row order, tokenizer, PRICE input policy, device/FP profile and receipts,
retain each returned raw input object, then qualify any derived moments.
Ordinary pre-existing logits are not accepted as module input vectors.
"""
import sys
from pocket4_layout import CHILD_SHA, SPECS, finite_f32_words, require, sha


class FrozenInputTaps:
    def __init__(self, cell, modules, max_batch_rows, max_markers, max_vectors):
        import torch
        require(sys.byteorder == "little", "raw F32LE export profile")
        require(tuple(modules) in (("act_head.2",), ("act_head.2", "scorer.1", "scorer.3")), "frozen module set")
        require(type(max_batch_rows) is int and max_batch_rows > 0
                and type(max_markers) is int and max_markers > 0, "explicit bounded batch profile")
        require(set(max_vectors) == set(modules)
                and all(type(n) is int and n > 0 for n in max_vectors.values()), "explicit vector cap")
        self.torch, self.cell, self.modules = torch, cell, tuple(modules)
        self.max_batch_rows, self.max_markers, self.max_vectors = max_batch_rows, max_markers, dict(max_vectors)
        self.handles, self.total, self.batch = [], dict.fromkeys(modules, 0), None
        self.forward_count = 0
        for module in self.modules:
            wrapper = cell.adapters[module]
            spec = SPECS[module]
            require(wrapper is cell.model.get_submodule(module)
                    and type(wrapper).__name__ == spec["wrapper"]
                    and wrapper.base.in_features == spec["full_input"]
                    and wrapper.base.out_features == spec["full_output"], "exact resident wrapper target")

    def __enter__(self):
        require(not self.handles, "no repeated hook registration")
        try:
            for name in self.modules:
                self.handles.append(self.cell.adapters[name].register_forward_pre_hook(self._hook(name)))
        except BaseException:
            for handle in self.handles:
                handle.remove()
            self.handles = []
            raise
        return self

    def __exit__(self, *args):
        for handle in self.handles:
            handle.remove()
        self.handles = []

    def begin_batch(self, role, ordered_row_keys, marker_mask, source_adapter_sha256):
        require(self.batch is None and role in ("new", "guard"), "one complete batch at a time")
        require(source_adapter_sha256 == CHILD_SHA, "fixed complete capture checkpoint")
        require(isinstance(ordered_row_keys, tuple) and 0 < len(ordered_row_keys) <= self.max_batch_rows
                and all(type(k) is str and k for k in ordered_row_keys), "frozen ordered source row keys")
        torch = self.torch
        require(not torch.is_grad_enabled() and not self.cell.model.training, "eval/no-grad producer required")
        require(marker_mask.dtype == torch.bool and marker_mask.ndim == 2
                and marker_mask.shape[0] == len(ordered_row_keys)
                and 0 < marker_mask.shape[1] <= self.max_markers, "actual batch marker mask")
        mask = marker_mask.detach().clone()
        mask_rows = mask.cpu().tolist()
        require(all(any(row) for row in mask_rows), "at least one valid answer marker per row")
        self.batch = {"role": role, "row_keys": ordered_row_keys, "mask": mask,
                      "mask_rows": mask_rows, "captured": {}, "source_adapter_sha256": CHILD_SHA}

    def _hook(self, name):
        def capture(_module, args):
            batch, torch = self.batch, self.torch
            require(batch is not None and name not in batch["captured"] and len(args) == 1,
                    "exactly one target-input hook per declared forward")
            x = args[0]
            require(not torch.is_grad_enabled() and not x.requires_grad and x.dtype == torch.float32,
                    "actual F32 no-grad input")
            b = len(batch["row_keys"])
            if name.startswith("scorer."):
                k = len(batch["mask_rows"][0])
                require(tuple(x.shape) == (b, k, 768), "post-LN/post-GELU scorer input B,K,768")
                selected = x[batch["mask"].to(device=x.device)]
                keys = [(batch["row_keys"][i], j) for i in range(b) for j in range(k)
                        if batch["mask_rows"][i][j]]
                policy = "VALID_MARKERS_ONLY_IN_ORIGINAL_BATCH_MARKER_ORDER"
            else:
                require(tuple(x.shape) == (b, 256), "full final ACT layer input B,256")
                selected = x[:, :64]
                keys = [(key, None) for key in batch["row_keys"]]
                policy = "ONE_ROW_VECTOR_FIRST_64_ACT_INPUT_COLUMNS"
            d = SPECS[name]["factor_input"]
            require(self.total[name] + len(keys) <= self.max_vectors[name], "frozen input-vector budget")
            raw = selected.detach().cpu().contiguous().numpy().tobytes(order="C")
            require(len(raw) == 4*len(keys)*d, "complete selected F32LE vectors")
            finite_f32_words(raw)
            batch["captured"][name] = {"module": name, "role": batch["role"], "shape": [len(keys), d],
                "dtype": "<f4", "raw": raw, "sha256": sha(raw), "ordered_vector_keys": keys,
                "selection_policy": policy, "source_adapter_sha256": CHILD_SHA}
        return capture

    def end_batch(self):
        require(self.batch is not None and set(self.batch["captured"]) == set(self.modules), "complete input capture")
        require(not self.torch.is_grad_enabled() and not self.cell.model.training, "unchanged eval/no-grad mode")
        result = self.batch["captured"]
        for name, item in result.items():
            self.total[name] += item["shape"][0]
        self.forward_count += 1
        self.batch = None
        return result


def moment_from_saved_input_words(ordered_objects, expected_dimension):
    """Future offline producer: fixed-order F64 sums, uncentered E[xx^T].

    The admitted outer contract must pin the full ordered object list and its
    row/role/source metadata. This function verifies only raw bytes/shapes and
    computes one explicit GEMM per saved batch; it does not qualify provenance.
    """
    import numpy as np
    require(expected_dimension in (64, 768) and ordered_objects, "fixed nonempty input scope")
    d, n = expected_dimension, 0
    first = np.zeros(d, dtype=np.float64)
    second = np.zeros((d, d), dtype=np.float64)
    for item in ordered_objects:
        raw = item["raw"]
        rows, columns = item["shape"]
        require(type(raw) is bytes and columns == d and type(rows) is int and rows > 0
                and len(raw) == 4*rows*d and sha(raw) == item["sha256"], "saved input object pin")
        finite_f32_words(raw)
        x = np.frombuffer(raw, dtype="<f4").astype(np.float64).reshape(rows, d)
        with np.errstate(over="raise", invalid="raise"):
            first += x.sum(axis=0)
            second += x.T @ x
        n += rows
    mean = first/n
    raw_second = second/n
    raw_second = (raw_second + raw_second.T)/2
    require(np.isfinite(mean).all() and np.isfinite(raw_second).all(), "finite F64 moments")
    return {"n": n, "mean": mean, "second": raw_second,
            "gemm_calls": len(ordered_objects), "centered_covariance": False}
