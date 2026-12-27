"""Explicit engineering-pair HIA backend; not a historical-parent model edit.

The sole synthetic target flips one fraction bit in an allowed scorer word.
This adaptation uses the unchanged native kernel and unchanged RecoveryStore.
No model quality is evaluated or authorized.
"""
import contextlib,hashlib,json,struct,time,uuid
from pathlib import Path
from native_parameter_transaction import NativeParameterTransaction
from transaction_recovery import identity,encoded,need
INPUT_PINS={
 "CURRENT_CANDIDATE.safetensors":(9988,"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"),
 "ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors":(9988,"2c8fe319f7e16c7848374eea6a8cbb073ecb0d9729daa2c9efdea6a82e781a3b"),
 "PARAMETER_TRANSACTION.so":(17832,"e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c"),
}
RECOVERY_SOURCE_SHA="22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e"
HEADER,PAYLOAD,COUNT=472,9516,2379
class NativePatchRejected(RuntimeError):
 def __init__(self,direction,packed_status):
  self.direction,self.packed_status=direction,packed_status
  super().__init__(f"HIA {direction} rejected: packed status {packed_status}")
def load_inputs(root):
 root=Path(root);raw={}
 for name,(length,digest) in INPUT_PINS.items():
  data=(root/name).read_bytes()
  need(len(data)==length and hashlib.sha256(data).hexdigest()==digest,"fixed engineering input identity: "+name)
  raw[name]=data
 parent=raw["CURRENT_CANDIDATE.safetensors"];target=raw["ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors"]
 need(8+struct.unpack("<Q",parent[:8])[0]==HEADER,"actual parent header")
 meta=json.loads(parent[8:HEADER])
 need(meta["model.scorer.1.A"]=={"dtype":"F32","shape":[2,768],"data_offsets":[264,6408]},"actual word66 belongs to first scorer factor")
 need(parent[:HEADER+264]==target[:HEADER+264],"header and ACT preserved")
 expected=bytearray(parent);word=int.from_bytes(parent[HEADER+264:HEADER+268],"little")
 need(word&0x7f800000!=0x7f800000 and (word^1)&0x7f800000!=0x7f800000,"finite engineering word")
 expected[HEADER+264:HEADER+268]=(word^1).to_bytes(4,"little")
 need(bytes(expected)==target and sum(a!=b for a,b in zip(parent,target))==1,"sole least-significant fraction bit perturbation")
 return parent,target,{name:identity(data) for name,data in raw.items()}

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
                "parent_role": "observed current adapter preimage; target is a newly constructed one-word engineering perturbation",
                "parent_snapshot": journal["parent"], "candidate_snapshot": journal["candidate"],
                "forward_native_receipt": self.forward_receipt,
                "parameter_native": self.input_identities["PARAMETER_TRANSACTION.so"],
                "publication_scope": "isolated temporary engineering trial; no adoption API",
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
             "only this published engineering trial")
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
        need(source == self.candidate, "native inverse requires exact active engineering target")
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
