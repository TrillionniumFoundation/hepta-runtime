import gzip
import hashlib
import json
from fractions import Fraction
from pathlib import Path
TARGET = "risk53_exact_action"
BUNDLE_SHA = "12647d1b556c845ce57a7b2710814acff9bb111779b019191585c8cdda717546"
CANONICAL_SHA = "ffe5803d9b042d14fde7efa461ccc669de6b9177796a73fe2ecaed1631f0c5fd"
CONTRACT_SHA = "ed5a0b127c978351628577ce25ead8e25700900d4c9357dfffef902647cc3e21"
def sha(body):
    return hashlib.sha256(body).hexdigest()
def pack(scores, tick, mask):
    if len(scores) != 6 or type(tick) is not int or type(mask) is not int:
        raise ValueError("complete typed six-action input required")
    if any(type(score) is not Fraction for score in scores):
        raise ValueError("exact rational scores required")
    return b"R1" + bytes((tick, mask)) + b"".join(bytes((score < 0,)) +
        abs(score.numerator).to_bytes(64, "little") + score.denominator.to_bytes(64, "little") for score in scores)
class FrozenActions:
    def __init__(self, compressed, contract):
        if sha(compressed) != BUNDLE_SHA or sha(Path(contract.__file__).read_bytes()) != CONTRACT_SHA:
            raise ValueError("frozen evidence or original arithmetic source changed")
        bundle = json.loads(gzip.decompress(compressed))
        if sha(contract.canonical(bundle)) != CANONICAL_SHA or len(bundle["rows"]) != 396:
            raise ValueError("complete original evidence required")
        self.records = []
        for index, row in enumerate(bundle["rows"]):
            if row["source_index"] != index:
                raise ValueError("complete source ordering required")
            values = contract.exact_point(Fraction(row["fee"]), Fraction(bundle["eta"]), Fraction(row["posterior"]),
                list(map(Fraction, row["expected_next"])), row["tick"], 1)
            scores = [Fraction(0)] + [values[name] for name in ("WAIT", "READ", "REPAIR", "PUT", "CALL")]
            for action in range(1, 4):
                if row["mask"] & (1 << action) and scores[action] != Fraction(row["teacher_normalized"][action - 1]):
                    raise ValueError("original continuation convention differs")
            self.records.append((row, scores, pack(scores, row["tick"], row["mask"])))
        self.records = tuple(self.records)
        self.record_digest = self.commitment()
        self.readout_sha256 = bundle["sources"]["readout"]["sha256"]
    def commitment(self):
        return sha(b"".join(raw + bytes((row["teacher_action"],)) for row, scores, raw in self.records))
    def observe(self, native):
        if len(self.records) != 396 or self.commitment() != self.record_digest:
            raise ValueError("frozen action table changed before execution")
        results = []
        for row, scores, raw in self.records:
            status, output = native(raw)
            if status != 0 or len(output) != 258 or output[0] != row["teacher_action"]:
                raise ValueError("native exact action disagrees with frozen teacher")
            results.append((output[0], output[1]))
        return dict(rows=len(results), actions=bytes(value[0] for value in results).hex(),
            ties=bytes(value[1] for value in results).hex(), bundle_sha256=BUNDLE_SHA,
            canonical_bundle_sha256=CANONICAL_SHA, readout_sha256=self.readout_sha256,
            authority="DENY_ALL", model_quality_admission=False)
