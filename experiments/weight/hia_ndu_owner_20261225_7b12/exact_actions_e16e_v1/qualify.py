import argparse
import ast
import ctypes
import json
import random
import struct
import sys
import tempfile
from fractions import Fraction
from pathlib import Path
from exact_gate import FrozenActions, TARGET, pack, sha
ROOT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument("--runtime", required=True, type=Path)
parser.add_argument("--compiler", type=Path)
parser.add_argument("--bundle", required=True, type=Path)
parser.add_argument("--old-output", required=True, type=Path)
args = parser.parse_args()
compiler = args.compiler or args.runtime / "compiler_62649"
owner_source = args.runtime / "revision2/owner"
if not (owner_source / "wsp_parameter_owner.py").is_file():
    owner_source = args.runtime / "owner"
reused_sources = json.loads((args.runtime / "recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
for dependency in ("wsp_parameter_owner.py", "word_patch.py", "word_patch.hepta"):
    assert sha((owner_source / dependency).read_bytes()) == reused_sources["owner/" + dependency]
sys.path[:0] = [str(compiler), str(args.runtime / "risk53_native_v1"), str(owner_source)]
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine, compile_program_machine
import risk_contract
from wsp_parameter_owner import SnapshotOwner, OwnerRejected, wire
from word_patch import TARGET as PATCH_TARGET
class Native:
    def __init__(self, source, target, name):
        program = assemble_program(source)
        image = emit_program_machine(program, foreign_buffer_exports=((target, 1 << 16),))
        commands = []
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="build-") as temporary:
            artifact = Path(temporary) / name
            built = compile_program_machine(image, program=program, output=artifact, linker="/usr/bin/ld",
                timeout_seconds=30, parent_death_guard=True, command_log=commands)
            artifact.replace(ROOT / name)
        self.receipt = {key: built[key] for key in ("profile", "core_sha256", "implementation_sha256", "object_sha256", "artifact_sha256", "artifact_bytes", "claims")}
        self.receipt.update(source_sha256=sha(source), commands=commands, artifact=name)
        self.library = ctypes.CDLL(str(ROOT / name))
        self.function = getattr(self.library, target)
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.function.restype = ctypes.c_uint64
        self.calls = 0
    def __call__(self, raw, extent=258):
        before = b"\xcc" * 32 + raw + b"\xcc" * 32
        initial = b"\xcc" * 32 + b"\xa5" * extent + b"\xcc" * 32
        source, output = ctypes.create_string_buffer(before), ctypes.create_string_buffer(initial)
        status = self.function(ctypes.addressof(source) + 32, len(raw), ctypes.addressof(output) + 32, extent)
        self.calls += 1
        assert source.raw == before + b"\0" and output.raw[:32] + output.raw[32 + extent:] == b"\xcc" * 64 + b"\0"
        body = output.raw[32:32 + extent]
        if status:
            assert body == b"\xa5" * extent
        return status, body
identity_path = args.runtime / "COMPILER_62649_OWNER_IDENTITY.json"
identity = json.loads(identity_path.read_bytes())
for relative, expected in identity["files"].items():
    body = (compiler / relative).read_bytes()
    assert len(body) == expected["bytes"] and sha(body) == expected["sha256"], relative
native = Native((ROOT / "exact_action.hia").read_bytes(), TARGET, "exact_action.so")
generator = random.Random(20261225)
cases = [[Fraction(0), Fraction(1), Fraction(1) + Fraction(1, 1 << 57), Fraction(-1), Fraction(-1), Fraction(-1)],
         [Fraction(0)] * 6, [Fraction(0)] + [Fraction(-1)] * 5,
         [Fraction(0)] + [Fraction((1 << 512) - 1, (1 << 511) + 1)] * 5]
for index in range(512):
    cases.append([Fraction(0)] + [Fraction(generator.getrandbits(generator.randint(1, 512)) * generator.choice((-1, 1)),
        generator.getrandbits(generator.randint(1, 512)) or 1) for action in range(5)])
for index, scores in enumerate(cases):
    tick, mask = (6, 49) if index > 3 and index % 4 == 0 else (index % 6, (55, 59, 51)[index % 3])
    legal = [action for action in range(6) if mask & (1 << action)]
    selected = max(legal, key=lambda action: scores[action])
    tie_mask = sum(1 << action for action in legal if scores[action] == scores[selected])
    status, output = native(pack(scores, tick, mask))
    assert status == 0 and output[:2] == bytes((selected, tie_mask)), index
zero_scores = [Fraction(0)] * 6
valid = pack(zero_scores, 0, 55)
malformed = [(valid[:length], 258, 10) for length in (0, 1, 777)] + [(valid + b"\0", 258, 10)]
malformed += [(valid, extent, 10) for extent in (0, 1, 257, 259)]
for offset, replacement in ((0, b"Q"), (1, b"2"), (4, b"\1"), (4 + 5 * 129, b"\2"),
                            (5, b"\1"), (69 + 5 * 129, bytes(64))):
    malformed.append((valid[:offset] + replacement + valid[offset + len(replacement):], 258, 10 if offset < 2 else 12))
for tick in range(8):
    for mask in range(256):
        if not risk_contract.legal_shape(tick, mask):
            malformed.append((valid[:2] + bytes((tick, mask)) + valid[4:], 258, 11))
for raw, extent, expected in malformed:
    assert native(raw, extent)[0] == expected
equivalent = bytearray(pack([Fraction(0), Fraction(1, 3), Fraction(1, 3), Fraction(0), Fraction(-1), Fraction(-1)], 0, 55))
equivalent[263:327], equivalent[327:391] = (2).to_bytes(64, "little"), (6).to_bytes(64, "little")
assert native(bytes(equivalent))[1][:2] == bytes((1, 6))
try:
    pack([Fraction(0)] + [Fraction(1 << 512)] * 5, 0, 55)
    raise AssertionError("oversized rational accepted")
except OverflowError:
    pass
frozen = FrozenActions(args.bundle.read_bytes(), risk_contract)
before_refusal = native.calls
try:
    FrozenActions(args.bundle.read_bytes() + b"\0", risk_contract)
    raise AssertionError("changed frozen source accepted")
except ValueError:
    assert native.calls == before_refusal
original_records = frozen.records
for damaged in (original_records[:-1], original_records[:1] + original_records):
    frozen.records = damaged
    try:
        frozen.observe(native)
        raise AssertionError("partial or duplicated action table accepted")
    except ValueError:
        assert native.calls == before_refusal
frozen.records = original_records
historical = frozen.observe(native)
old_output = args.old_output.read_bytes()
assert sha(old_output) == "1afc2384f2da7a9c3cb14bc0b199394f125860849bb58a07fd5a1090c5f131b8"
old_rows = risk_contract.decode_output(old_output)["rows"]
unresolved = [index for index, row in enumerate(old_rows) if row["certified_action"] == risk_contract.UNKNOWN_ACTION]
tie_bytes = bytes.fromhex(historical["ties"])
assert len(unresolved) == 31 and sum(tie_bytes[index].bit_count() > 1 for index in unresolved) == 20
for index, (row, scores, raw) in enumerate(frozen.records):
    assert row["state_fee_sha256"] == old_rows[index]["state_fee_sha256"]
    assert tie_bytes[index] == sum(1 << action for action in range(6) if row["mask"] & (1 << action) and scores[action] == scores[row["teacher_action"]])
positive_margins = []
for index in unresolved:
    row, scores, raw = frozen.records[index]
    ranked = sorted((scores[action] for action in range(6) if row["mask"] & (1 << action)), reverse=True)
    if ranked[0] > ranked[1]:
        positive_margins.append(ranked[0] - ranked[1])
assert min(positive_margins) == Fraction(1, 1 << 57)
historical.update(prior_unresolved=31, resolved_exact_ties=20, resolved_positive_margins=11,
    minimum_positive_margin=str(min(positive_margins)), tie_masks={str(mask): sum(tie_bytes[index] == mask for index in unresolved) for mask in (6, 10)},
    max_component_bits=max(max(abs(score.numerator).bit_length(), score.denominator.bit_length()) for row, scores, raw in frozen.records for score in scores),
    old_output_sha256=sha(old_output), original_evidence_unchanged=args.old_output.read_bytes() == old_output)
patch = Native((owner_source / "word_patch.hepta").read_bytes(), PATCH_TARGET, "word_patch.so")
class Backend:
    def __init__(self):
        self.artifacts, self.fault = {}, False
    def put(self, body):
        identity = sha(body)
        self.artifacts[identity] = body
        return dict(sha256=identity)
    def read(self, reference):
        return self.artifacts[reference["sha256"]]
    def invoke(self, lease, target, buffers):
        assert target == PATCH_TARGET
        raw = bytes.fromhex(buffers[0]["bytes_hex"])
        status, output = patch(raw, buffers[1]["byte_length"] - int(self.fault))
        self.last_status = status
        return dict(termination_confirmed=True, status="returned", values=[status], artifact=lease["artifact"], generation=lease["generation"],
            buffers=[dict(argument=0, kind="readbuf", artifact=self.put(raw)), dict(argument=1, kind="mutbuf", artifact=self.put(output))])
owner_results = []
for scenario in ("accept", "reject", "rollback_failure"):
    backend = Backend()
    parent = bytes(1568)
    candidate_words = [0] * 196
    domain = list(range(144)) + [192, 193, 194]
    for index in domain:
        candidate_words[index] = 0x3ff0000000000000
    candidate = struct.pack("<196Q", *candidate_words)
    request = wire(dict(parent_sha256=sha(parent), candidate_sha256=sha(candidate)))
    quality_input = pack([Fraction(0), Fraction(2), Fraction(1 if scenario == "accept" else 3), Fraction(0), Fraction(-1), Fraction(-1)], 0, 55)
    def quality(raw_request):
        assert raw_request == request
        status, output = native(quality_input)
        assert status == 0
        return dict(json.loads(request), accepted=output[0] == 1, evaluation_complete=True)
    owner = SnapshotOwner(":memory:", backend, quality_validator=quality)
    owner.bind_identity("synthetic-exact-action-contract")
    head = owner.initialize(backend.put(parent))
    lease = dict(artifact=dict(sha256=patch.receipt["artifact_sha256"]), generation="local-test-only")
    owner.stage("stage", head, lease, [[index, 0, candidate_words[index]] for index in domain], candidate_sha256=sha(candidate))
    staged, decision = owner.inspect(), backend.put(request)
    backend.fault = scenario == "rollback_failure"
    if backend.fault:
        try:
            owner.decide("decision", staged, decision)
            raise AssertionError("failed rollback published")
        except RuntimeError as failure:
            assert "wrong extent" in str(failure)
        assert owner.inspect()["state"] == "quality_pending" and owner.inspect()["reservation"] == "decision"
        assert owner.db.execute("SELECT phase FROM operations WHERE request_key='decision'").fetchone()[0] == "unknown"
        owner_results.append(dict(scenario=scenario, state="quality_pending", operation="unknown", native_status=backend.last_status, candidate_not_published_ready=True))
    else:
        result = owner.decide("decision", staged, decision)
        assert result["status"] == ("quality_accepted" if scenario == "accept" else "quality_rejected_rolled_back")
        assert backend.read(owner.inspect()["artifact"]) == (candidate if scenario == "accept" else parent)
        call_counts = (native.calls, patch.calls)
        assert owner.decide("decision", staged, decision) == result and call_counts == (native.calls, patch.calls)
        owner_results.append(dict(scenario=scenario, status=result["status"], full_196_words_verified=True, replay_added_calls=0))
    owner.close()
for path in ROOT.glob("*.py"):
    tree = ast.parse(path.read_text())
    assert not any(isinstance(node, ast.Name) and len(node.id) == 1 for node in ast.walk(tree))
result = dict(completed=True, compiler=identity["provenance"], compiler_files_verified=len(identity["files"]),
    differential_cases=len(cases), atomic_refusals=len(malformed), historical=historical, owners=owner_results,
    native_calls=native.calls, patch_native_calls=patch.calls, builds=[native.receipt, patch.receipt],
    source_pins={path.name: sha(path.read_bytes()) for path in ROOT.iterdir() if path.suffix in (".py", ".hia")},
    codelease_admission_performed=False, production_applied=False, synthetic_owner_weights=True)
(ROOT / "RESULT.json").write_text(json.dumps(result, sort_keys=True) + "\n")
print(json.dumps({key: value for key, value in result.items() if key not in ("historical", "builds")}, sort_keys=True))
