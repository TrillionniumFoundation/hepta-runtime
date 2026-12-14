"""Hard per-kind/per-case native budget and durable private byte transcripts."""
import json
import os
from pathlib import Path
import time
from api import NativeController, sha
from patch_backend import Wsp18PatchBackend
from fixture_io import canonical, need, write_new

class Ledger:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=False, exist_ok=False)
        self.stream = (self.root / "NATIVE_LEDGER.jsonl").open("xb", buffering=0)
        self.counts = {"controller": 0, "patch": 0}
        self.returned = {"controller": 0, "patch": 0}
        self.case = "not_started"
        self.by_case = {}

    def event(self, value):
        raw = canonical(value) + b"\n"
        n = self.stream.write(raw)
        need(n == len(raw), "native ledger short write")
        os.fsync(self.stream.fileno())

    def reserve(self, kind, mode):
        need(kind in self.counts, "unknown native budget kind")
        hard = {"controller": 47, "patch": 6}
        need(self.counts[kind] < hard[kind], "overall native budget exhausted")
        row = self.by_case.setdefault(self.case, {"controller": 0, "patch": 0})
        case_hard = {"controller": 14 if self.case == "abi_refusals" else 11, "patch": 0 if self.case == "abi_refusals" else 2}
        need(row[kind] < case_hard[kind], "per-case native budget exhausted")
        self.counts[kind] += 1; row[kind] += 1
        identity = kind + "_" + str(self.counts[kind]).zfill(3)
        self.event({"event": "before_native", "id": identity, "kind": kind,
            "mode": mode, "case": self.case, "monotonic": time.monotonic(),
            "counts_upper_bound": dict(self.counts)})
        return identity

    def record_return(self, kind, identity, transcript):
        self.returned[kind] += 1
        write_new(self.root / (identity + ".json"), canonical(transcript))
        self.event({"event": "native_returned", "id": identity, "kind": kind,
            "case": self.case, "returned": dict(self.returned),
            "transcript_sha256": sha(canonical(transcript))})

    def close(self):
        self.stream.close()

class BudgetController(NativeController):
    def __init__(self, target, binding, ledger):
        super().__init__(target, binding)
        self.ledger = ledger
        self._native_fn = self.fn
        self._active_identity = None
        self.fn = self._tracked_call

    def _tracked_call(self, a, na, b, nb, out, no):
        if self._active_identity is None:
            return self._native_fn(a, na, b, nb, out, no)
        before = (a.raw, b.raw, out.raw)
        status = int(self._native_fn(a, na, b, nb, out, no))
        after = (a.raw, b.raw, out.raw)
        self.ledger.record_return("controller", self._active_identity, {
            "state_before_hex": before[0].hex(), "event_before_hex": before[1].hex(),
            "output_before_hex": before[2].hex(), "state_input_after_hex": after[0].hex(),
            "event_input_after_hex": after[1].hex(), "output_after_hex": after[2].hex(),
            "status": status, "extents": [na, nb, no]})
        return status

    def transition(self, state, event):
        # All framing/host validations precede the reservation. Every reserved
        # call is an upper bound until the FFI function returns.
        event.packet()
        identity = self.ledger.reserve("controller", "transaction_transition")
        self._active_identity = identity
        try:
            return super().transition(state, event)
        finally:
            self._active_identity = None

class BudgetPatch(Wsp18PatchBackend):
    def __init__(self, target, receipt, ledger):
        super().__init__(target, receipt)
        self.ledger = ledger
        self._native_fn = self.fn
        self._active_identity = None
        self.fn = self._tracked_call

    def _tracked_call(self, a, na, b, nb, out, no):
        need(self._active_identity is not None, "native patch call without reservation")
        before = (a.raw, b.raw, out.raw)
        status = int(self._native_fn(a, na, b, nb, out, no))
        after = (a.raw, b.raw, out.raw)
        self.ledger.record_return("patch", self._active_identity, {
            "base_before_hex": before[0].hex(), "patch_before_hex": before[1].hex(),
            "output_before_hex": before[2].hex(), "base_after_hex": after[0].hex(),
            "patch_after_hex": after[1].hex(), "output_after_hex": after[2].hex(),
            "status": status, "extents": [na, nb, no]})
        return status

    def apply(self, base, patch):
        need(isinstance(base, bytes) and len(base) == 1568 and isinstance(patch, bytes)
             and len(patch) <= 196*24 and len(patch) % 24 == 0, "bounded native patch packet")
        identity = self.ledger.reserve("patch", "actual_parameter_write_or_inverse")
        self._active_identity = identity
        try:
            return super().apply(base, patch)
        finally:
            self._active_identity = None
