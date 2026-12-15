# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Reserve and fsync before every FFI call; exact private transcript after return."""
import os
import time
from api import NativeController
from patch_backend import Wsp18PatchBackend
from axis1_io import need, canonical, identity, write_new, new_directory, fsync_dir

class Ledger:
    def __init__(self, root):
        self.root = root
        new_directory(root)
        fd = os.open(root/"NATIVE_LEDGER.jsonl",
                     os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
        self.stream = os.fdopen(fd, "wb", buffering=0)
        fsync_dir(root)
        self.upper = {"controller":0, "patch":0}
        self.returned = {"controller":0, "patch":0}
        self.transcript_pins = {}
        self.pending = None

    def record(self, event):
        raw = canonical(event) + b"\n"
        need(self.stream.write(raw) == len(raw), "private native ledger short write")
        os.fsync(self.stream.fileno())

    def reserve(self, kind):
        need(self.pending is None, "a native call already lacks a recorded return")
        need(kind in self.upper and self.upper[kind] < {"controller":11,"patch":2}[kind],
             "fixed AXIS1 single-transaction native budget")
        self.upper[kind] += 1
        call = kind + "_" + str(self.upper[kind]).zfill(2)
        self.pending = call
        self.record({"event":"before_native", "id":call, "kind":kind,
                     "upper_bound":dict(self.upper), "monotonic":time.monotonic()})
        return call

    def returned_call(self, kind, call, transcript):
        need(self.pending == call, "exact outstanding native owner")
        raw = canonical(transcript)
        pin = write_new(self.root/(call+".json"), raw, 32768)
        self.returned[kind] += 1
        self.transcript_pins[call] = pin
        self.record({"event":"native_returned", "id":call, "kind":kind,
                     "returned":dict(self.returned), "transcript":pin})
        self.pending = None

    def close(self):
        self.stream.close()

class BudgetController(NativeController):
    def __init__(self, target, binding, ledger):
        super().__init__(target, binding)
        self.ledger, self._actual_fn, self._call = ledger, self.fn, None
        self.fn = self._tracked

    def _tracked(self, src, ns, evt, ne, out, no):
        need(self._call is not None, "unreserved controller call forbidden")
        before = (src.raw, evt.raw, out.raw)
        status = int(self._actual_fn(src, ns, evt, ne, out, no))
        after = (src.raw, evt.raw, out.raw)
        self.ledger.returned_call("controller", self._call,
            {"state_before_hex":before[0].hex(), "event_before_hex":before[1].hex(),
             "output_before_hex":before[2].hex(), "state_input_after_hex":after[0].hex(),
             "event_input_after_hex":after[1].hex(), "output_after_hex":after[2].hex(),
             "status_u64":status, "extents":[ns,ne,no]})
        return status

    def transition(self, state, event):
        event.packet()
        self._call = self.ledger.reserve("controller")
        try:
            return super().transition(state, event)
        finally:
            self._call = None

class BudgetPatch(Wsp18PatchBackend):
    def __init__(self, target, receipt, ledger):
        super().__init__(target, receipt)
        self.ledger, self._actual_fn, self._call = ledger, self.fn, None
        self.fn = self._tracked

    def _tracked(self, base, nb, patch, np, out, no):
        need(self._call is not None, "unreserved patch call forbidden")
        before = (base.raw, patch.raw, out.raw)
        status = int(self._actual_fn(base, nb, patch, np, out, no))
        after = (base.raw, patch.raw, out.raw)
        self.ledger.returned_call("patch", self._call,
            {"base_before_hex":before[0].hex(), "patch_before_hex":before[1].hex(),
             "output_before_hex":before[2].hex(), "base_after_hex":after[0].hex(),
             "patch_after_hex":after[1].hex(), "output_after_hex":after[2].hex(),
             "status_u64":status, "extents":[nb,np,no]})
        return status

    def apply(self, base, patch):
        need(isinstance(base, bytes) and len(base) == 1568
             and isinstance(patch, bytes) and len(patch) == 24, "exact one-word physical patch")
        self._call = self.ledger.reserve("patch")
        try:
            return super().apply(base, patch)
        finally:
            self._call = None
