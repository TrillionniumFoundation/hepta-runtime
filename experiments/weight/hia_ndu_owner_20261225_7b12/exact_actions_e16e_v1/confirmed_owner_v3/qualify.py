import argparse
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import resource
import signal
import sqlite3
import struct
import subprocess
import sys
import time
import traceback
from bindings import IMAGES, LABELS, ROOT, load, pin, require, wire

SCENARIOS = (("accept", "accept"), ("reject", "reject"), ("write", "kill_write"), ("write", "recover_write"), ("stage", "kill_stage"), ("stage", "recover_stage"), ("commit", "kill_commit"), ("commit", "consume_commit"), ("inverse", "kill_inverse"), ("inverse", "fail_recovery"), ("inverse", "finish_recovery"))
KILLED = {"kill_write", "kill_stage", "kill_commit", "kill_inverse", "fail_recovery"}

def events(directory):
    path = directory / "events.private.jsonl"
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []

def rejection(backend, name, function, code):
    before = backend.calls
    try:
        function()
    except Exception as error:
        require(getattr(error, "code", str(error)) == code, "UNEXPECTED_REJECTION:" + str(error))
    else:
        raise AssertionError("unexpected permission: " + name)
    require(backend.calls == before, "REJECTED_REQUEST_EXECUTED")
    backend.record(event="rejection_check", name=name, code=code, native_calls=0)

def boundaries(backend):
    import codec
    for tick, mask in ((0, 51), (6, 49)):
        raw = codec.pack(bytes(1272), bytes(424), bytes(48), tick, mask)
        output, invocation = backend.call("affine", codec.TARGET, raw, 232)
        require(codec.decode(output)[:2] == (0, mask), "FIRST_INDEX_TIE")
    zero = codec.pack(bytes(1272), bytes(424), bytes(48), 0, 51)
    for raw, status in ((zero[:-1], 10), (zero[:3] + b"\x31" + zero[4:], 11)):
        backend.call("affine", codec.TARGET, raw, 232, status)
    tiny = struct.pack("<159d", 2.0 ** -96, *([0.0] * 158))
    features = struct.pack("<53d", 2.0 ** -96, *([0.0] * 52))
    output, invocation = backend.call("affine", codec.TARGET, codec.pack(tiny, features, bytes(48), 0, 51), 232)
    require(codec.decode(output) == (1, 2, [0, 1, 0, 0, 0, 0]), "Q192_PRODUCT")
    for value, code in ((2.0 ** -97, "Q96_UNREPRESENTABLE"), (-2.0 ** -97, "Q96_UNREPRESENTABLE"), (33.0, "ABS_VALUE_OVER_32"), (float("inf"), "NONFINITE")):
        rejection(backend, "codec_" + value.hex(), lambda: codec.pack(struct.pack("<159d", value, *([0.0] * 158)), bytes(424), bytes(48), 0, 51), code)
    for first, second, selected, ties in ((0.0, 0.0, 0, 51), (0.0, 2.0 ** -57, 1, 2), (0.0, -2.0 ** -57, 0, 49), (0.5, 0.25, 0, 49), (-0.5, -0.25, 1, 2), (-0.5, -0.5, 0, 51)):
        raw = codec.pack(bytes(1272), bytes(424), struct.pack("<6d", first, second, first, first, first, first), 0, 51)
        output, invocation = backend.call("quality", codec.TARGET, raw, 232)
        require(output[:2] == bytes((selected, ties)), "EXACT_TINY_TIE")
    backend.record(event="boundaries_passed", codec_refusals=4, malformed_atomic=2, exact_ties_and_tiny=6, affine_ties_and_tiny=3)

def child(configuration, evidence, directory, mode, cpu_limit):
    from backend import OfficialBackend
    from confirmed_owner import ConfirmedOwner
    from parameter_contract import PARENT_BYTES
    from qualification_backend import durable
    from wsp_parameter_owner import SnapshotOwner
    backend, owner = OfficialBackend(directory, configuration), None
    backend.cpu_limit = cpu_limit
    resource.setrlimit(resource.RLIMIT_CPU, (math.ceil(cpu_limit), math.ceil(cpu_limit) + 1))
    database = directory / "owner.sqlite"
    try:
        if not database.exists():
            seed = SnapshotOwner(database, backend, quality_validator=None)
            identity = seed.bind_identity("risk159/confirmed-v3/" + evidence.identity)
            seed.initialize(backend.put(PARENT_BYTES))
            seed.close()
            durable(directory / "IDENTITY.private.json", wire(identity))
        identity = json.loads((directory / "IDENTITY.private.json").read_bytes())
        arguments = dict(source=Path(configuration["runtime"]) / "revision2/owner", expected_identity=identity, evidence=evidence)
        if mode == "accept":
            rejection(backend, "unexpected_identity", lambda: ConfirmedOwner(database, backend, **{**arguments, "expected_identity": {**identity, "id": "unexpected-owner"}}), "E_RECOVERY_IDENTITY")
        owner = ConfirmedOwner(database, backend, **arguments)
        require(owner.inspect()["quarantined"], "BOOT_NOT_QUARANTINED")
        rejection(backend, "boot_unadmitted", owner.consume, "E_RECOVERY_UNADMITTED")
        previous = [event["lease"] for event in events(directory) if event["event"] == "lease_acquired" and event["name"] == "patch"]
        fresh = backend.grant()
        if previous:
            require(fresh["id"] not in [lease["id"] for lease in previous], "LEASE_NOT_FRESH")
            rejection(backend, "old_boot_lease", lambda: owner.admit(previous[-1]), "E_RECOVERY_UNADMITTED")
        rejection(backend, "wrong_image", lambda: owner.admit({**fresh, "artifact": {**fresh["artifact"], "sha256": "0" * 64}}), "E_RECOVERY_IMAGE")
        owner.admit(fresh)
        backend.record(event="fresh_admission", mode=mode, owner=identity, boot=owner.boot, head=owner.inspect()["head"])
        if mode.startswith("recover_") or mode in ("fail_recovery", "finish_recovery"):
            expected = owner.inspect()["head"]
            rejection(backend, "pending_stays_quarantine", owner.consume, "E_RECOVERY_QUARANTINE")
            if mode == "fail_recovery":
                backend.short_output = True
                try:
                    owner.recover_parent("restore", expected)
                except RuntimeError as error:
                    require(str(error) == "native output has wrong extent", "INVERSE_FAILURE_KIND")
                else:
                    raise AssertionError("failed inverse was accepted")
                require(wire(owner.inspect()["head"]) == wire(expected), "FAILED_INVERSE_PUBLISHED")
                rejection(backend, "failed_inverse_stays_quarantine", owner.consume, "E_RECOVERY_QUARANTINE")
                backend.record(event="inverse_failure_retained", attempts=[dict(row) for row in owner.owner.db.execute("SELECT * FROM recovery_attempts")])
                backend.short_output, backend.crash_patch = False, 2
                owner.recover_parent("restore", expected)
                raise AssertionError("recovery crash hook did not run")
            restored = owner.recover_parent("restore", expected)
            before = backend.calls
            require(wire(owner.recover_parent("restore", expected)) == wire(restored) and backend.calls == before, "RECOVERY_DUPLICATE")
            require(owner.consume() == PARENT_BYTES, "PARENT_RESTORATION")
            require(restored["attempt"] == (3 if mode == "finish_recovery" else 1), "RECOVERY_ATTEMPT")
            backend.record(event="recovery_verified", result=restored, attempts=[dict(row) for row in owner.owner.db.execute("SELECT * FROM recovery_attempts")])
        elif mode == "consume_commit":
            require(owner.consume() == evidence.parameters[LABELS[0]], "COMMITTED_CANDIDATE_CHANGED")
            decision = json.loads((directory / "DECISION.private.json").read_bytes())
            before = backend.calls
            result = owner.decide("decision", decision["head"], decision["artifact"])
            require(result["status"] == "quality_accepted" and backend.calls == before, "COMMITTED_DUPLICATE")
            owner.affine(owner.consume(), LABELS[0])
            backend.record(event="committed_consumption_verified", candidate_sha256=pin(owner.consume())["sha256"], duplicate_native_calls=0)
        else:
            label = LABELS[1] if mode in ("reject", "kill_inverse") else LABELS[0]
            expected = owner.inspect()["head"]
            if mode == "accept":
                boundaries(backend)
                rejection(backend, "wrong_candidate", lambda: owner.stage("invalid", expected, "unlisted"), "CANDIDATE_ALLOWLIST")
                rejection(backend, "wrong_control", lambda: owner.stage("invalid", expected, label, control_profile_sha256="wrong"), "CONTROL_PROFILE")
                altered = evidence.edits(label)
                altered[0][2] ^= 1
                rejection(backend, "altered_edits", lambda: owner.stage("invalid", expected, label, edits=altered), "EXACT_159_EDITS")
            backend.crash_patch = 1 if mode == "kill_write" else 2 if mode == "kill_inverse" else 0
            stage = owner.stage("stage", expected, label)
            require(stage["status"] == "staged" and owner.owner.read(stage["head"]["artifact"]) == evidence.parameters[label], "ACTUAL159_STAGE")
            before = backend.calls
            require(wire(owner.stage("stage", expected, label)) == wire(stage) and backend.calls == before, "STAGE_DUPLICATE")
            if mode == "kill_stage":
                backend.record(event="planned_SIGKILL_after_stage_commit", head=stage["head"])
                os.kill(os.getpid(), signal.SIGKILL)
            request = owner.request(stage["head"], label)
            if mode == "accept":
                forged = backend.put(wire({**request, "accepted": True}))
                rejection(backend, "caller_accept_flag", lambda: owner.decide("invalid", stage["head"], forged), "DECISION_BINDING")
            artifact = backend.put(wire(request))
            durable(directory / "DECISION.private.json", wire(dict(head=stage["head"], artifact=artifact)))
            result = owner.decide("decision", stage["head"], artifact)
            require(result["status"] == ("quality_accepted" if label == LABELS[0] else "quality_rejected_rolled_back"), "REAL_QUALITY_OUTCOME")
            if mode == "kill_commit":
                backend.record(event="planned_SIGKILL_after_quality_commit", result=result)
                os.kill(os.getpid(), signal.SIGKILL)
            before = backend.calls
            require(wire(owner.decide("decision", stage["head"], artifact)) == wire(result) and backend.calls == before, "DECISION_DUPLICATE")
            require(owner.consume() == (evidence.parameters[label] if label == LABELS[0] else PARENT_BYTES), "CONSUMED_PARAMETER_IDENTITY")
            backend.record(event="transaction_verified", result=result, label=label, duplicate_native_calls=0)
        backend.close()
        rejection(backend, "released_lease", owner.consume, "E_RECOVERY_UNADMITTED")
        backend.record(event="child_complete", mode=mode)
    except BaseException as error:
        backend.record(event="unexpected_failure", error_type=type(error).__name__, error=str(error))
        raise
    finally:
        if owner is not None:
            owner.close()
        backend.close()

def cleanup(configuration, directory):
    from backend import OfficialBackend
    from hepta.hia_agent_service import HIAAgentService
    backend = OfficialBackend(directory, configuration)
    records = events(directory)
    released = {event["lease"]["id"] for event in records if event["event"] == "lease_released"}
    for event in records:
        if event["event"] == "lease_acquired" and event["lease"]["id"] not in released:
            lease, role = event["lease"], event["role"]
            require(lease["artifact"]["sha256"] == IMAGES[event["name"]], "CLEANUP_SCOPE")
            service = HIAAgentService(str(Path(configuration[role + "_admission"]) / "hia-state"), artifact_roots=(str(directory),))
            try:
                result = service.release_slot(lease)
                require(result["released"], "CRASHED_LEASE_RELEASE")
                backend.record(event="lease_released", name=event["name"], lease=lease, result=result, crashed_process_cleanup=True)
            finally:
                service.close()

def summarize(output, evidence):
    import codec
    result = dict(native_calls={}, native_failures=[], quality={}, affine_rows=[], rejection_checks=[], recovery_attempts=[], official_leases_acquired=0, official_leases_released=0)
    for directory in sorted(path for path in output.iterdir() if path.is_dir()):
        for event in events(directory):
            kind = event["event"]
            if kind == "native_complete":
                result["native_calls"][event["name"]] = result["native_calls"].get(event["name"], 0) + 1
                if event["result"].get("values") != [0]:
                    result["native_failures"].append(dict(case=directory.name, name=event["name"], status=event["result"].get("values")))
                    buffer = event["result"]["buffers"][1]
                    require((directory / "cas" / buffer["artifact"]["sha256"]).read_bytes() == b"\xa5" * buffer["byte_length"], "FAILURE_NOT_ATOMIC")
            elif kind == "affine_row":
                label, index = event["label"], event["index"]
                row = evidence.body["rows"][index]
                weights = list(map(Fraction.from_float, struct.unpack("<159d", evidence.parameters[label])))
                features = list(map(Fraction.from_float, struct.unpack("<53d", bytes.fromhex(row["features"]))))
                scores = list(map(Fraction.from_float, struct.unpack("<6d", bytes.fromhex(row["parents"]))))
                for action in range(3):
                    scores[action + 1] += sum((weights[action * 53 + column] * features[column] for column in range(53)), Fraction())
                legal = [action for action in range(6) if row["mask"] & (1 << action)]
                maximum = max(scores[action] for action in legal)
                wanted = min(action for action in legal if scores[action] == maximum)
                ties = sum(1 << action for action in legal if scores[action] == maximum)
                native = codec.decode((directory / "cas" / event["output"]["sha256"]).read_bytes())
                matches = native[:2] == (wanted, ties) and [Fraction(numerator, 2 ** 192) for numerator in native[2]] == scores
                result["affine_rows"].append(dict(case=directory.name, label=label, index=index, exact_match=matches, native_action=native[0], saved_F64_action=row["actions"][label], F64_match=native[0] == row["actions"][label], exact_score_pin=pin(wire(list(map(str, scores))))))
            elif kind == "quality_result":
                quality = json.loads((directory / "cas" / event["artifact"]["sha256"]).read_bytes())
                label = quality["candidate_label"]
                rows = []
                for row in quality["rows"]:
                    gates = {dict(mean="mean", pooled_CVaR95="risk", calls="calls", J="NDU_strict")[check["metric"]]: check["passed"] for check in row["checks"]}
                    require(gates == evidence.body["expected_gates"][row["cohort"]][row["law"]][row["baseline"]][label], "REVIEW_GATE_DISAGREEMENT")
                    rows.append(dict(cohort=row["cohort"], law=row["law"], baseline=row["baseline"], accepted=row["accepted"], gates=gates))
                result["quality"][label] = dict(accepted=quality["accepted"], rows=rows)
            elif kind == "rejection_check":
                result["rejection_checks"].append(dict(case=directory.name, name=event["name"], code=event["code"]))
            elif kind == "lease_acquired":
                result["official_leases_acquired"] += 1
            elif kind == "lease_released":
                result["official_leases_released"] += 1
            elif kind == "recovery_verified" and directory.name == "inverse":
                result["recovery_attempts"] = [dict(attempt=row["attempt"], phase=row["phase"]) for row in event["attempts"]]
    result.update(affine_exact_mismatches=sum(not row["exact_match"] for row in result["affine_rows"]), affine_F64_action_mismatches=sum(not row["F64_match"] for row in result["affine_rows"]), transport_refusals=[{name: value for name, value in event.items() if name not in ("pid", "CPU_seconds")} for directory in output.iterdir() if directory.is_dir() for event in events(directory) if event["event"] == "transport_refusal"])
    return result

def main(options, configuration, evidence):
    from backend import cpu
    from qualification_backend import durable
    started, attempts, failure = time.monotonic(), [], None
    preparation = sum(json.loads(line)["CPU_seconds"] for line in (ROOT / "FREEZE_ATTEMPTS.private.jsonl").read_bytes().splitlines())
    ledger = ROOT / "ATTEMPTS.private.jsonl"
    previous = [json.loads(line) for line in ledger.read_bytes().splitlines()] if ledger.exists() else []
    previous_cpu = sum(record["execution_CPU_seconds"] for record in previous)
    previous_results = [json.loads((Path(record["output"]) / "RESULT.private.json").read_bytes())["result"] for record in previous]
    previous_wall = sum(record["wall_seconds"] for record in previous_results)
    output = options.output.resolve()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        for group, mode in SCENARIOS:
            remaining = 120 - preparation - previous_cpu - cpu() - 1
            require(remaining > 6 and previous_wall + time.monotonic() - started < 239, "RESOURCE_ENVELOPE")
            directory = output / group
            directory.mkdir(exist_ok=True)
            command = [sys.executable, "-B", str(ROOT / "qualify.py"), "--output", str(directory), "--child", mode, "--cpu-limit", str(remaining)]
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                transcript = process.communicate(timeout=max(1, 240 - previous_wall - (time.monotonic() - started)))[0]
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                transcript = process.communicate()[0]
                failure = "WALL_ENVELOPE"
            durable(output / (mode + ".log"), transcript)
            attempts.append(dict(case=mode, group=group, command=command, exit=process.returncode, expected_exit=-9 if mode in KILLED else 0))
            cleanup(configuration, directory)
            require(process.returncode == attempts[-1]["expected_exit"] and failure is None, "CHILD_EXIT:" + mode)
        load()
        result = summarize(output, evidence)
        require(result["official_leases_acquired"] == result["official_leases_released"] == 33, "LEASE_ACCOUNTING")
        require(not result["affine_exact_mismatches"] and not result["affine_F64_action_mismatches"] and not result["transport_refusals"], "AFFINE_QUALIFICATION")
        require(result["recovery_attempts"] == [dict(attempt=1, phase="failed"), dict(attempt=2, phase="interrupted"), dict(attempt=3, phase="complete")], "FAILURE_LEDGER")
    except Exception as error:
        failure = failure or str(error)
        durable(output / "FAILURE.private.txt", traceback.format_exc().encode())
        result = summarize(output, evidence)
    used, elapsed = cpu(), time.monotonic() - started
    completed = failure is None and used + preparation + previous_cpu <= 120 and elapsed + previous_wall <= 240
    result.update(completed=completed, command_exit=0 if completed else 1, failure=failure, execution_CPU_seconds=used, preparation_CPU_seconds=preparation,
                  prior_execution_CPU_seconds=previous_cpu, cumulative_CPU_seconds=used + preparation + previous_cpu, wall_seconds=elapsed, cumulative_execution_wall_seconds=elapsed + previous_wall, subprocesses=len(attempts), planned_SIGKILLs=sum(attempt["exit"] == -9 for attempt in attempts),
                  reused_formal_generation="1", current_compiler_emissions=0, current_Worker_admission_calls=0, ctypes_calls=0, images=IMAGES, evidence_sha256=evidence.identity,
                  source_freeze=pin((ROOT / "SOURCE_FREEZE.json").read_bytes()), historical_missing_dependency_pin_preserved=True, finite_saved_evidence_only=True,
                  actual_edit_cost=None, score_after_actual_edit_cost=None, new_PMFs=0, new_training_steps=0, new_worlds=0, production_adoption=False)
    result["previous_attempts"] = [{name: record[name] for name in ("completed", "command_exit", "failure", "execution_CPU_seconds", "wall_seconds", "source_freeze")} for record in previous_results]
    durable(output / "RESULT.private.json", wire(dict(result=result, attempts=attempts)) + b"\n")
    public = dict(result, subprocess_results=[{name: attempt[name] for name in ("case", "exit", "expected_exit")} for attempt in attempts], private_result=pin((output / "RESULT.private.json").read_bytes()))
    durable(output / "QUALIFICATION_SUMMARY.json", wire(public) + b"\n")
    durable(ROOT / "QUALIFICATION_SUMMARY.json", wire(public) + b"\n")
    with (ROOT / "ATTEMPTS.private.jsonl").open("ab") as stream:
        stream.write(wire(dict(output=str(output), exit=result["command_exit"], execution_CPU_seconds=used, cumulative_CPU_seconds=result["cumulative_CPU_seconds"], failure=failure)) + b"\n")
    print(json.dumps({name: result[name] for name in ("completed", "command_exit", "cumulative_CPU_seconds", "wall_seconds", "failure", "native_calls")}, sort_keys=True))
    return result["command_exit"]

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--child", choices=[mode for group, mode in SCENARIOS])
    parser.add_argument("--cpu-limit", type=float, default=120)
    options = parser.parse_args()
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    configuration, evidence = load()
    if options.child:
        child(configuration, evidence, options.output, options.child, options.cpu_limit)
    else:
        sys.exit(main(options, configuration, evidence))
