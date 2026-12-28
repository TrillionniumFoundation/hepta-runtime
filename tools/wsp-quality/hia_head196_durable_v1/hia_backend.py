"""HIA memory backend for the unchanged host RecoveryStore temporary trial.

The two pinned HIA ELFs compute parameter bytes and a numerical reject mask.
RecoveryStore owns locks, durable snapshots/journal, publication, and fallback.
"""
import contextlib
import fcntl
import hashlib
import json
import struct
import time
import uuid
from pathlib import Path

from native_parameter_transaction import NativeParameterTransaction
from native_quality import NativeQualityGate
from quality_packet import compile_packet
from transaction_recovery import identity, encoded, need

INPUT_PINS = {'CANDIDATE.safetensors': (2208, '1f8aac0c95384273fdfabbfbdd1c0e0cb6351c1b6d7f46bdb93ed877cb2b69f5'), 'LEGACY147_PARENT.safetensors': (1656, '06963666c48236b351659a94a2ca68d57a7beb044a61b45ac0f3687210f1b951'), 'PARAMETER_TRANSACTION.so': (17760, '32e0facb37a3ac76e8da2c5c09e98cdf618d2a78a6e378419c9c4aec4eba0dfd'), 'PARENT.safetensors': (2208, '00ffd72514932ca02b96c48659daffc8b7928cf3838e4f53b958309a1cd86901'), 'QUALITY_CONTRACT_independent.json': (1289, 'ce79e1ff4fbb53e8e8064e5695d54d0cae2c1128b05e4a11c2dc6b32b38a0816'), 'QUALITY_CONTRACT_learned.json': (1285, 'a4e0a84b9c1bdcf5affd367b7975694f325698fd0c5142245bacdddea285ba76'), 'QUALITY_EVIDENCE_independent.json': (1898, '00fb5095304c287b9bb382f7569f7a03149905f35af5de81aa036fc800cdfd97'), 'QUALITY_EVIDENCE_learned.json': (1891, 'a1da146b5d43894a6821ed8872eb90e032f857776e23c9e94b4ce975bb2ffe3f'), 'QUALITY_GATE.so': (13720, '0ec33c255385152f08616d2304df9da89e7ce7ba9aae1aecccd69554ddcfee8c'), 'QUALITY_PACKET_independent.json': (1189, 'cd7c38a2e9d310245a25be1fbe053c29fda7004283a7418ad3a23990da2d4f77'), 'QUALITY_PACKET_learned.json': (1185, '261443d234cdb91d9a9c2c8b7c8b9d1271d69cebe94fd73c36a0284fc4baaace'), 'QUALITY_TRANSPORT.public.json': (2854, '41491a277b88db5d8f86c40fff941c324a8de418944e64748798bad70968c503')}
RECOVERY_SOURCE_SHA = "22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e"
SEALS = {"F_ADD_SEALS": 1033, "F_GET_SEALS": 1034, "F_SEAL_SEAL": 1,
         "F_SEAL_SHRINK": 2, "F_SEAL_GROW": 4, "F_SEAL_WRITE": 8}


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
    parent, child = raw["PARENT.safetensors"], raw["CANDIDATE.safetensors"]
    offset = 8 + struct.unpack("<Q", parent[:8])[0]
    need(offset == 640 and parent[:offset] == child[:offset], "identical typed header")
    header = json.loads(parent[8:offset])
    need(header["head196"] == {"dtype": "F64", "shape": [196], "data_offsets": [0, 1568]},
         "actual F64 head196 layout")
    need(sum(parent[640+8*i:648+8*i] != child[640+8*i:648+8*i] for i in range(196)) == 164,
         "actual changed word count")
    need(sum(a != b for a, b in zip(parent, child)) == 1152, "actual changed byte count")
    observations = {}
    for law in ("learned", "independent"):
        observation = json.loads(raw["QUALITY_PACKET_"+law+".json"])
        replay = compile_packet(raw["QUALITY_CONTRACT_"+law+".json"], raw["QUALITY_EVIDENCE_"+law+".json"],
                                expected_evidence_sha256=INPUT_PINS["QUALITY_EVIDENCE_"+law+".json"][1])
        need(observation == replay, "exact replay of directed full quality packet")
        need(type(observation["expected_mask"]) is int and observation["expected_mask"] == 30
             and observation["external_statistical_validity_verified"] is False
             and observation["native_execution"] is False, "registered-bound packet scope")
        words = [int(x,16) for x in observation["argument_hex"]]
        need(len(words)==6 and words[-1]==2, "registered holdout quality ABI")
        need(observation["identities"]["comparison_id"] == "nine-readout-v1/"+law+"/pooled/joint_b17_q-minus-e6",
             "exact registered comparison direction")
        observations[law] = observation
    return parent, child, observations, {name: identity(data) for name, data in raw.items()}



class HiaBackend:
    """One isolated trial with native byte generation and unchanged host recovery."""

    def __init__(self, inputs, store):
        self.inputs, self.store = Path(inputs), store
        self.parent, self.candidate, self.observations, self.input_identities = load_inputs(inputs)
        need(hashlib.sha256(Path(__file__).with_name("transaction_recovery.py").read_bytes()).hexdigest()
             == RECOVERY_SOURCE_SHA, "unchanged recovery source")
        self.invocation_id = uuid.uuid4().hex
        self.transaction_id = None
        self.receipts = []
        self.parameter = NativeParameterTransaction(
            self.inputs / "PARAMETER_TRANSACTION.so", INPUT_PINS["PARAMETER_TRANSACTION.so"][1])
        self.quality_calls = 0
        self.closed = False
        self.forward_receipt = None

    def _record(self, row):
        row = {"schema": "hepta.wsp.hia-head196-durable-native-call.v1",
               "adapter_invocation_id": self.invocation_id,
               "transaction_id": self.transaction_id,
               "sequence": len(self.receipts) + 1,
               "recorded_unix_ns": time.time_ns(), **row}
        name = f"HIA_CALL_{row['sequence']:04d}.private.json"
        data = encoded(row)
        # Immutable, fsynced call receipt before any subsequent publication.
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
            "native_symbol": "wsp_f64_196_transaction",
            "argument_words_hex": self.parameter.last_arguments_hex,
            "packed_status": status, "abi_status": status >> 32,
            "core_status": status & ((1 << 32) - 1),
            "input_artifact": identity(source), "expected_words": identity(expected),
            "replacement_words": identity(replacement), "output_artifact": identity(result),
            "read_only_inputs_preserved": True,
        })
        if status:
            need(result == source, "rejected native patch partially wrote memory")
            raise NativePatchRejected(direction, status)
        need(result == target, "native output differs from full pinned artifact")
        need(all(result[640+8*i:648+8*i] == target[640+8*i:648+8*i] for i in range(196)),
             "all 196 native output words")
        return result, receipt

    def make_candidate(self, expected=None, replacement=None, source=None):
        need(self.forward_receipt is None, "one candidate generation per backend")
        result, receipt = self._apply(
            "forward", self.parent if source is None else source,
            self.parent[640:] if expected is None else expected,
            self.candidate[640:] if replacement is None else replacement, self.candidate)
        self.forward_receipt = receipt
        return result

    @contextlib.contextmanager
    def trial(self, after_active_replace=None, expected=None, replacement=None, source=None):
        # Native rejection occurs before RecoveryStore.prepare or publication.
        candidate = self.make_candidate(expected=expected, replacement=replacement, source=source)

        def bound_after_replace():
            journal = self.store.journal()
            need(journal["phase"] == "prepared" and self.store.active() == candidate,
                 "owned publication window")
            self.transaction_id = journal["transaction_id"]
            binding = {
                "schema": "hepta.wsp.hia-head196-durable-binding.v1",
                "adapter_invocation_id": self.invocation_id,
                "transaction_id": self.transaction_id,
                "journal_owner": "unchanged host RecoveryStore",
                "journal_owner_source_sha256": RECOVERY_SOURCE_SHA,
                "parent_snapshot": journal["parent"], "candidate_snapshot": journal["candidate"],
                "forward_native_receipt": self.forward_receipt,
                "parameter_native": self.input_identities["PARAMETER_TRANSACTION.so"],
                "quality_native": self.input_identities["QUALITY_GATE.so"],
                "quality_source_packets": {law:self.input_identities["QUALITY_PACKET_"+law+".json"] for law in self.observations},
                "publication_scope": "isolated temporary typed-artifact trial; no adoption API",
            }
            self.store.create("HIA_BINDING.private.json", encoded(binding), mode=0o400)
            self.store.event("hia_backend_bound", transaction_id=self.transaction_id,
                             adapter_invocation_id=self.invocation_id,
                             forward_native_receipt=self.forward_receipt)
            if after_active_replace is not None:
                after_active_replace()

        with self.store.candidate_trial(self.parent, candidate,
                                        after_active_replace=bound_after_replace):
            yield self

    def evaluate(self):
        need(self.transaction_id is not None and self.store.active() == self.candidate,
             "evaluate only this published candidate")
        added = []
        for name, value in SEALS.items():
            if hasattr(fcntl, name):
                need(getattr(fcntl, name) == value, "Linux seal UAPI value")
            else:
                setattr(fcntl, name, value)
                added.append(name)
        masks = {}
        with NativeQualityGate(self.inputs / "QUALITY_GATE.so", INPUT_PINS["QUALITY_GATE.so"][1]) as quality:
            for law, packet in self.observations.items():
                mask = quality.evaluate_words([int(x,16) for x in packet["argument_hex"]])
                need(mask == packet["expected_mask"] and mask != 0, "actual registered numerical rejection")
                masks[law] = mask
                self._record({
                    "operation": "quality", "native_sha256": INPUT_PINS["QUALITY_GATE.so"][1],
                    "native_symbol": "wsp_quality_gate", "argument_words_hex": packet["argument_hex"],
                    "law": law, "native_mask": mask,
                    "source_packet": self.input_identities["QUALITY_PACKET_"+law+".json"],
                    "source_comparison": packet["identities"]["comparison_id"],
                    "source_quality_evidence_sha256": packet["evidence_sha256"],
                    "python_seal_constant_names_added": added,
                    "external_statistical_validity_verified": False, "deployment_authorized": False})
            self.quality_calls += quality.calls
        return masks

    def restore_and_readback(self):
        need(self.transaction_id is not None, "this backend owns a published trial")
        journal = self.store.journal()
        need(journal["transaction_id"] == self.transaction_id
             and journal["phase"] in ("prepared", "published"), "owned pending journal")
        source = self.store.active()
        need(source == self.candidate, "native inverse requires exact active candidate")
        result, _ = self._apply("inverse", source, self.candidate[640:], self.parent[640:], self.parent)
        return result

    def close(self):
        if not self.closed:
            self.parameter.close()
            self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
