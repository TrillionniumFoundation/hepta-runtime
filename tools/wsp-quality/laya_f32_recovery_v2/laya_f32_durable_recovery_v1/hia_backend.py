"""Laya F32 native byte editing inside the unchanged host RecoveryStore.

'parent' denotes the trial preimage (the observed current candidate), not an
observed complete historical parent. This backend never evaluates model quality.
"""
import contextlib
import hashlib
import json
import struct
import time
import uuid
from pathlib import Path

from native_parameter_transaction import NativeParameterTransaction
from transaction_recovery import identity, encoded, need

INPUT_PINS = {
    "CURRENT_CANDIDATE.safetensors": (9988, "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"),
    "SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors": (9988, "9df4e4f18d21c76fc0c661e20e7970733a41e1ee86be34ef83ec48882fbdb3e2"),
    "RECORDED_PARENT_FOUR_SCORER.safetensors": (9572, "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"),
    "PARAMETER_TRANSACTION.so": (17832, "e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c"),
}
RECOVERY_SOURCE_SHA = "22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e"
HEADER, PAYLOAD, COUNT = 472, 9516, 2379


class NativePatchRejected(RuntimeError):
    def __init__(self, direction, packed_status):
        self.direction, self.packed_status = direction, packed_status
        super().__init__(f"HIA {direction} rejected: packed status {packed_status}")


def load_inputs(root):
    root = Path(root)
    raw = {}
    for name, (length, digest) in INPUT_PINS.items():
        data = (root / name).read_bytes()
        need(len(data) == length and hashlib.sha256(data).hexdigest() == digest,
             "fixed input identity: " + name)
        raw[name] = data
    current = raw["CURRENT_CANDIDATE.safetensors"]
    diagnostic = raw["SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors"]
    historical = raw["RECORDED_PARENT_FOUR_SCORER.safetensors"]
    need(8 + struct.unpack("<Q", current[:8])[0] == HEADER, "actual candidate header")
    need(current[:HEADER + 264] == diagnostic[:HEADER + 264], "header and ACT preserved")
    header = json.loads(current[8:HEADER])
    hp = 8 + struct.unpack("<Q", historical[:8])[0]
    prior = json.loads(historical[8:hp])
    need(len(header) == 6 and len(prior) == 4, "observed six-versus-four tensor boundary")
    for name, meta in prior.items():
        need(name.startswith("model.scorer.") and meta["dtype"] == header[name]["dtype"] == "F32"
             and meta["shape"] == header[name]["shape"], "corresponding historical scorer tensor")
        a0, a1 = meta["data_offsets"]
        b0, b1 = header[name]["data_offsets"]
        need(diagnostic[HEADER+b0:HEADER+b1] == historical[hp+a0:hp+a1], "exact historical scorer bytes")
    need(sum(current[HEADER+4*i:HEADER+4*i+4] != diagnostic[HEADER+4*i:HEADER+4*i+4]
             for i in range(COUNT)) == 2214, "actual changed F32 words")
    need(sum(a != b for a, b in zip(current, diagnostic)) == 7882, "actual changed bytes")
    return current, diagnostic, {name: identity(data) for name, data in raw.items()}


class HiaBackend:
    def __init__(self, inputs, store):
        self.inputs, self.store = Path(inputs), store
        self.parent, self.candidate, self.input_identities = load_inputs(inputs)
        need(hashlib.sha256(Path(__file__).with_name("transaction_recovery.py").read_bytes()).hexdigest()
             == RECOVERY_SOURCE_SHA, "unchanged recovery source")
        self.invocation_id, self.transaction_id = uuid.uuid4().hex, None
        self.receipts, self.forward_receipt = [], None
        self.parameter = NativeParameterTransaction(
            self.inputs / "PARAMETER_TRANSACTION.so", INPUT_PINS["PARAMETER_TRANSACTION.so"][1])
        self.closed = False
        self.quality_calls = 0

    def _record(self, row):
        row = {"schema": "hepta.wsp.laya-f32-durable-native-call.v1",
               "adapter_invocation_id": self.invocation_id,
               "transaction_id": self.transaction_id, "sequence": len(self.receipts) + 1,
               "recorded_unix_ns": time.time_ns(), **row}
        name = f"HIA_CALL_{row['sequence']:04d}.private.json"
        data = encoded(row)
        self.store.create(name, data, mode=0o400)
        ref = {"file": name, **identity(data)}
        self.receipts.append({"receipt": ref, **row})
        return ref

    def _apply(self, direction, source, expected, replacement, target):
        need(not self.closed, "open HIA backend")
        artifact = bytearray(source)
        status = self.parameter.apply(artifact, expected, replacement)
        result = bytes(artifact)
        receipt = self._record({
            "operation": direction, "native_sha256": INPUT_PINS["PARAMETER_TRANSACTION.so"][1],
            "native_symbol": "wsp_f32_laya2379_transaction",
            "argument_words_hex": self.parameter.last_arguments_hex,
            "packed_status": status, "abi_status": status >> 32, "core_status": status & ((1 << 32) - 1),
            "input_artifact": identity(source), "expected_words": identity(expected),
            "replacement_words": identity(replacement), "output_artifact": identity(result),
            "read_only_inputs_preserved": True, "model_quality_evaluated": False})
        if status:
            need(result == source, "rejected native patch partially wrote memory")
            raise NativePatchRejected(direction, status)
        need(result == target, "native output differs from full pinned artifact")
        need(result[:HEADER + 264] == self.parent[:HEADER + 264], "header and ACT byte preservation")
        need(all(result[HEADER+4*i:HEADER+4*i+4] == target[HEADER+4*i:HEADER+4*i+4]
                 for i in range(COUNT)), "all2379 native output words")
        return result, receipt

    def make_candidate(self, expected=None, replacement=None, source=None):
        need(self.forward_receipt is None, "one candidate generation per backend")
        result, receipt = self._apply(
            "forward", self.parent if source is None else source,
            self.parent[HEADER:] if expected is None else expected,
            self.candidate[HEADER:] if replacement is None else replacement, self.candidate)
        self.forward_receipt = receipt
        return result

    @contextlib.contextmanager
    def trial(self, after_active_replace=None, expected=None, replacement=None, source=None):
        candidate = self.make_candidate(expected=expected, replacement=replacement, source=source)

        def bound_after_replace():
            journal = self.store.journal()
            need(journal["phase"] == "prepared" and self.store.active() == candidate, "owned publication window")
            self.transaction_id = journal["transaction_id"]
            binding = {
                "schema": "hepta.wsp.laya-f32-durable-binding.v1",
                "adapter_invocation_id": self.invocation_id, "transaction_id": self.transaction_id,
                "journal_owner": "unchanged host RecoveryStore",
                "journal_owner_source_sha256": RECOVERY_SOURCE_SHA,
                "parent_role": "original current candidate preimage; not historical parent model",
                "parent_snapshot": journal["parent"], "candidate_snapshot": journal["candidate"],
                "forward_native_receipt": self.forward_receipt,
                "parameter_native": self.input_identities["PARAMETER_TRANSACTION.so"],
                "publication_scope": "isolated temporary diagnostic trial; no adoption API",
                "quality_evaluated": False, "complete_historical_parent_claimed": False}
            self.store.create("HIA_BINDING.private.json", encoded(binding), mode=0o400)
            self.store.event("hia_backend_bound", transaction_id=self.transaction_id,
                             adapter_invocation_id=self.invocation_id, forward_native_receipt=self.forward_receipt)
            if after_active_replace is not None:
                after_active_replace()

        with self.store.candidate_trial(self.parent, candidate, after_active_replace=bound_after_replace):
            yield self

    def record_engineering_reversal(self):
        need(self.transaction_id is not None and self.store.active() == self.candidate,
             "only this published diagnostic trial")
        row = {"schema": "hepta.wsp.laya-f32-engineering-reversal.v1",
               "transaction_id": self.transaction_id, "decision": "rollback_required_by_qualification_protocol",
               "quality_evaluated": False, "quality_gate_called": False,
               "statistical_evidence_supplied": False, "deployment_authorized": False}
        self.store.create("ENGINEERING_REVERSAL.json", encoded(row), mode=0o400)
        self.store.event("engineering_reversal", **row)
        return row

    def restore_and_readback(self):
        need(self.transaction_id is not None, "this backend owns a published trial")
        journal = self.store.journal()
        need(journal["transaction_id"] == self.transaction_id
             and journal["phase"] in ("prepared", "published"), "owned pending journal")
        source = self.store.active()
        need(source == self.candidate, "native inverse requires exact active diagnostic candidate")
        result, _ = self._apply("inverse", source, self.candidate[HEADER:], self.parent[HEADER:], self.parent)
        return result

    def close(self):
        if not self.closed:
            self.parameter.close()
            self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
