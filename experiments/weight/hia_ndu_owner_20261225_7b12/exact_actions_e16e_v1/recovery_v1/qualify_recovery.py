import argparse
import ast
import json
import os
from pathlib import Path
import resource
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from recovery import IMAGE_SHA256, PINS, RecoveryOwner, RecoveryRejected, digest, load_owner, wire
from qualification_backend import NativeBackend, durable

ROOT = Path(__file__).resolve().parent

def refused(operation, code):
    try:
        operation()
    except Exception as error:
        assert getattr(error, "code", None) == code, (type(error).__name__, getattr(error, "code", None), code)
    else:
        raise AssertionError("expected refusal " + code)

def logical(database):
    with sqlite3.connect(database) as connection:
        return {table: connection.execute("SELECT * FROM " + table + " ORDER BY 1").fetchall()
                for table in ("head", "versions", "operations", "owner_identity")}

def child(arguments):
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    fixture = json.loads((arguments.case / "fixture.json").read_bytes())
    mode = arguments.child
    backend = NativeBackend(arguments.case / "cas", arguments.image,
                            crash_on=2 if mode == "rollback_crash" else 1 if mode in ("stage_write_crash", "recovery_crash") else 0,
                            reject=mode in ("recovery_failure", "recovery_cap"), quality_available=mode != "accepted_reopen")
    identity = dict(fixture["identity"])
    options = dict(source=arguments.owner_source, expected_identity=identity, quality_validator=backend.quality, admission_validator=backend.validate)
    database = arguments.case / "owner.sqlite3"
    if mode in ("wrong_identity", "locked"):
        if mode == "wrong_identity":
            identity["id"] = "0" * 32
        before = logical(database)
        refused(lambda: RecoveryOwner(database, backend, **options), "E_RECOVERY_IDENTITY" if mode == "wrong_identity" else "E_RECOVERY_LOCKED")
        assert logical(database) == before and backend.calls == 0
        print(json.dumps(dict(mode=mode, refused=True, no_native_call=True)))
        return
    owner = RecoveryOwner(database, backend, **options)
    try:
        view = owner.inspect()
        assert view["quarantined"] and not view["consumable"]
        refused(owner.consume, "E_RECOVERY_UNADMITTED")
        refused(lambda: owner.recover_parent("recovery", view["head"]), "E_RECOVERY_UNADMITTED")
        refused(lambda: owner.admit(dict(artifact=dict(sha256="0" * 64), generation="wrong")), "E_RECOVERY_IMAGE")
        refused(lambda: owner.admit(dict(artifact=dict(sha256=IMAGE_SHA256), generation="stale.boot")), "E_RECOVERY_UNADMITTED")
        owner.admit(backend.grant())
        if mode in ("stage_write_crash", "before_quality", "accepted_crash", "rollback_crash"):
            owner.stage("stage", view["head"], fixture["edits"], candidate_sha256=fixture["candidate"]["sha256"])
            staged = owner.owner.inspect()
            if mode == "before_quality":
                assert owner.inspect()["quarantined"]
                os.kill(os.getpid(), signal.SIGKILL)
            owner.decide("decision", staged, fixture["reject"] if mode == "rollback_crash" else fixture["accept"])
            os.kill(os.getpid(), signal.SIGKILL)
        if mode == "accepted_reopen":
            assert owner.consume() == backend.read(fixture["candidate"])
            stage = json.loads(owner.owner.db.execute("SELECT reply FROM operations WHERE request_key='stage'").fetchone()[0])
            first = owner.decide("decision", stage["head"], fixture["accept"])
            assert owner.decide("decision", stage["head"], fixture["accept"]) == first
            assert backend.calls == 0 and first["status"] == "quality_accepted"
            refused(lambda: owner.recover_parent("unneeded", owner.owner.inspect()), "E_RECOVERY_STATE")
            candidate_bytes = backend.read(fixture["candidate"])
            candidate_words = list(struct.unpack("<196Q", candidate_bytes))
            changes = [[0, candidate_words[0], candidate_words[0] ^ 8192]]
            candidate_words[0] ^= 8192
            writer = owner.original.SnapshotOwner(database, backend, quality_validator=backend.quality)
            original_inspect, inspect_calls = owner.owner.inspect, 0
            def interleaving_inspect():
                nonlocal inspect_calls
                head = original_inspect()
                inspect_calls += 1
                if inspect_calls == 1:
                    writer.stage("interleaving-stage", head, backend.lease, changes,
                                 candidate_sha256=digest(struct.pack("<196Q", *candidate_words)))
                return head
            owner.owner.inspect = interleaving_inspect
            try:
                assert owner.consume() == candidate_bytes
            finally:
                owner.owner.inspect = original_inspect
                writer.close()
            refused(owner.consume, "E_RECOVERY_QUARANTINE")
            owner.recover_parent("interleaving-recovery", owner.owner.inspect())
            assert owner.consume() == candidate_bytes
            print(json.dumps(dict(mode=mode, duplicate_decision_no_quality_or_native=True, exact_candidate=True, boot_quarantine=True,
                                  concurrent_pending_candidate_not_consumed=True, interleaving_native_calls=backend.calls)))
            return
        frozen = arguments.case / "recovery_expected.json"
        if not frozen.exists():
            durable(frozen, wire(view["head"]))
        expected = json.loads(frozen.read_bytes())
        if expected["state"] == "ready" and expected["reservation"] == "stage":
            row = owner.owner.db.execute("SELECT request FROM operations WHERE request_key='stage'").fetchone()
            request = json.loads(row[0])
            refused(lambda: owner.owner.stage("stage", request["expected"], request["lease"], request["edits"], candidate_sha256=request["candidate_sha256"]), "E_WSP_UNKNOWN")
        before = logical(database)["operations"]
        if mode == "tampered_artifact":
            original = backend.read(expected["artifact"])
            durable(backend.root / expected["artifact"]["sha256"], original[:-1] + bytes((original[-1] ^ 1,)))
            refused(lambda: owner.recover_parent("recovery", expected), "E_WSP_ARTIFACT")
            durable(backend.root / expected["artifact"]["sha256"], original)
            assert owner.inspect()["quarantined"] and backend.calls == 0
        elif mode in ("recovery_failure", "recovery_cap"):
            for position in range(3 if mode == "recovery_cap" else 1):
                try:
                    owner.recover_parent("recovery", expected)
                except RuntimeError as error:
                    assert str(error) == "native output has wrong extent"
                else:
                    raise AssertionError("native failure published")
            if mode == "recovery_cap":
                refused(lambda: owner.recover_parent("recovery", expected), "E_RECOVERY_ATTEMPT_LIMIT")
                refused(lambda: owner.recover_parent("new-key", expected), "E_RECOVERY_KEY_CONFLICT")
            assert owner.inspect()["quarantined"]
        else:
            result = owner.recover_parent("recovery", expected)
            count = backend.calls
            if mode == "recovered_reopen":
                assert count == 0
            assert owner.recover_parent("recovery", expected) == result and backend.calls == count
            altered = dict(expected, epoch=expected["epoch"] + 1)
            refused(lambda: owner.recover_parent("recovery", altered), "E_RECOVERY_REQUEST_CONFLICT")
            assert owner.consume() == backend.read(fixture["parent"])
            assert result["complete_parent_restored"] and not result["candidate_admitted"]
        assert logical(database)["operations"] == before
        attempts = [dict(row) for row in owner.owner.db.execute("SELECT attempt,phase,result FROM recovery_attempts ORDER BY attempt")]
        print(json.dumps(dict(mode=mode, boot_quarantine=True, native_calls=backend.calls, original_operations_unchanged=True,
                             head=owner.owner.inspect(), attempts=attempts, exact_196_words=True)))
    finally:
        owner.close()

def main(arguments):
    resource.setrlimit(resource.RLIMIT_CPU, (10, 12))
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    original = load_owner(arguments.owner_source)
    assert not hasattr(original.SnapshotOwner, "recover")
    temporary = Path(tempfile.mkdtemp(prefix="wsp-e16e-recovery-v1-", dir="/tmp"))
    result = dict(completed=False, temporary_root=str(temporary), synthetic_parameters_only=True, production_owner_used=False,
                  native_image_sha256=IMAGE_SHA256, original_source_pins=PINS, formal_worker_readmission_claimed=False,
                  single_cpu=list(os.sched_getaffinity(0)), commands=[], scenarios=[])
    started = time.monotonic()
    def run(case, mode, expected_exit=0):
        assert len(result["commands"]) < 24
        command = [sys.executable, "-B", str(Path(__file__).resolve()), "--owner-source", str(arguments.owner_source),
                   "--image", str(arguments.image), "--child", mode, "--case", str(case)]
        completed = subprocess.run(command, capture_output=True, timeout=10)
        receipt = dict(argv=command, exit=completed.returncode, expected_exit=expected_exit,
                       stdout=completed.stdout.decode(), stderr=completed.stderr.decode())
        result["commands"].append(receipt)
        durable(case / (mode + ".receipt.json"), wire(receipt))
        assert completed.returncode == expected_exit, receipt
        if completed.stdout:
            result["scenarios"].append(json.loads(completed.stdout))
    def setup(name):
        case = temporary / name
        case.mkdir(mode=0o700)
        backend = NativeBackend(case / "cas", arguments.image)
        parent_words = [0x3ff0000000000000 + index for index in range(196)]
        parent_words[150:153] = [0x8000000000000000, 1, 0x000fffffffffffff]
        edits = [[index, parent_words[index], parent_words[index] ^ 4096] for index in list(range(144)) + [192, 193, 194]]
        candidate_words = parent_words[:]
        for index, before, after in edits:
            candidate_words[index] = after
        parent = backend.put(struct.pack("<196Q", *parent_words))
        candidate = dict(sha256=digest(struct.pack("<196Q", *candidate_words)))
        assert not (backend.root / candidate["sha256"]).exists()
        owner = original.SnapshotOwner(case / "owner.sqlite3", backend, quality_validator=backend.quality)
        identity = owner.bind_identity("synthetic-recovery-qualification")
        owner.initialize(parent)
        owner.close()
        decisions = {label: backend.put(wire(dict(parent_sha256=parent["sha256"], candidate_sha256=candidate["sha256"], accepted=accepted)))
                     for label, accepted in (("accept", True), ("reject", False))}
        durable(case / "fixture.json", wire(dict(identity=identity, parent=parent, candidate=candidate, edits=edits, **decisions)))
        return case
    try:
        for name, crash in (("write_before_stage_commit", "stage_write_crash"), ("write_before_quality", "before_quality"),
                            ("quality_committed", "accepted_crash"), ("rollback_interrupted", "rollback_crash")):
            case = setup(name)
            run(case, crash, -signal.SIGKILL)
            fixture = json.loads((case / "fixture.json").read_bytes())
            assert digest((case / "cas" / fixture["candidate"]["sha256"]).read_bytes()) == fixture["candidate"]["sha256"]
            if crash == "stage_write_crash":
                run(case, "wrong_identity")
            run(case, "accepted_reopen" if crash == "accepted_crash" else "recover")
            if crash != "accepted_crash":
                run(case, "recovered_reopen")
        case = setup("recovery_interrupted")
        run(case, "before_quality", -signal.SIGKILL)
        run(case, "recovery_crash", -signal.SIGKILL)
        run(case, "recover")
        assert result["scenarios"][-1]["attempts"][0]["phase"] == "interrupted"
        case = setup("native_failure_retained")
        run(case, "before_quality", -signal.SIGKILL)
        run(case, "recovery_failure")
        run(case, "recover")
        assert result["scenarios"][-1]["attempts"][0]["phase"] == "failed"
        case = setup("artifact_identity_rejected")
        run(case, "before_quality", -signal.SIGKILL)
        run(case, "tampered_artifact")
        run(case, "recover")
        case = setup("bounded_failure")
        run(case, "before_quality", -signal.SIGKILL)
        run(case, "recovery_cap")
        fixture = json.loads((case / "fixture.json").read_bytes())
        backend = NativeBackend(case / "cas", arguments.image)
        owner = RecoveryOwner(case / "owner.sqlite3", backend, source=arguments.owner_source,
                              expected_identity=fixture["identity"], quality_validator=backend.quality, admission_validator=backend.validate)
        try:
            run(case, "locked")
        finally:
            owner.close()
        for path in ROOT.glob("*.py"):
            assert not any(isinstance(node, ast.Name) and len(node.id) == 1 for node in ast.walk(ast.parse(path.read_bytes())))
        result["completed"] = True
    finally:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        events = [json.loads(line) for path in temporary.glob("*/cas/events.jsonl") for line in path.read_bytes().splitlines()]
        result.update(wall_seconds=time.monotonic() - started, cpu_seconds=usage.ru_utime + usage.ru_stime + children.ru_utime + children.ru_stime,
                      source_pins={path.name: digest(path.read_bytes()) for path in ROOT.glob("*.py")}, native_calls=sum(event["event"] == "native_enter" for event in events),
                      candidate_first_materialized_by_native=True, intentional_sigkill_count=sum(entry["exit"] == -signal.SIGKILL for entry in result["commands"]))
        assert result["cpu_seconds"] < 60
        durable(temporary / "RESULT.json", wire(result))
        with (ROOT / "ATTEMPTS.jsonl").open("ab") as stream:
            stream.write(wire(dict(completed=result["completed"], temporary_root=str(temporary), cpu_seconds=result["cpu_seconds"], source_pins=result["source_pins"])) + b"\n")
        durable(ROOT / "RESULT.json", wire(result))
        print(json.dumps(dict(completed=result["completed"], processes=len(result["commands"]), cpu_seconds=result["cpu_seconds"], temporary_root=str(temporary))))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--owner-source", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--child")
    parser.add_argument("--case", type=Path)
    arguments = parser.parse_args()
    os.umask(0o077)
    child(arguments) if arguments.child else main(arguments)
