import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import resource
import sys
import time

from exact_gate import TARGET, pack


def pin(content):
    return {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}


def save(path, record):
    with path.open("x") as stream:
        json.dump(record, stream, sort_keys=True, allow_nan=False)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=False)
    inputs = options.output / "inputs"
    inputs.mkdir()
    started, cpu_started = time.monotonic(), time.process_time()
    children_before = resource.getrusage(resource.RUSAGE_CHILDREN)
    compiler = options.compiler or options.runtime / "compiler_62649"
    identity = json.loads((options.runtime / "COMPILER_62649_OWNER_IDENTITY.json").read_bytes())
    for relative, expected in identity["files"].items():
        assert pin((compiler / relative).read_bytes()) == {name: expected[name] for name in ("bytes", "sha256")}
    worker_source = options.runtime / "revision2/owner"
    if not (worker_source / "service_worker.py").is_file():
        worker_source = options.runtime / "owner"
    expected_worker = json.loads((options.runtime / "recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    assert pin((worker_source / "service_worker.py").read_bytes())["sha256"] == expected_worker["owner/service_worker.py"]
    sys.path[:0] = [str(compiler), str(worker_source)]
    from service_worker import Worker
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import AgentRejected
    from tools.hia_agent_native_qualification import Session, ToolClient
    source = (Path(__file__).parent / "exact_action.hia").read_text()
    scores = [
        [Fraction(0), Fraction(1), Fraction(1) + Fraction(1, 1 << 57), Fraction(0), Fraction(-1), Fraction(-1)],
        [Fraction(0), Fraction(1, 3), Fraction(1, 3), Fraction(0), Fraction(-1), Fraction(-1)],
        [Fraction(0)] + [Fraction(-1)] * 5,
        [Fraction(0), Fraction((1 << 512) - 1, (1 << 511) + 1), Fraction(1), Fraction(0), Fraction(-1), Fraction(-1)],
    ]
    cases = [(pack(values, 0, 55), 258, 0,
              bytes((max((0, 1, 2, 4, 5), key=lambda action: values[action]),
                     sum(1 << action for action in (0, 1, 2, 4, 5) if values[action] == max(values[action] for action in (0, 1, 2, 4, 5))))))
             for values in scores]
    malformed = bytearray(cases[0][0])
    malformed[69:133] = bytes(64)
    cases.extend(((bytes(malformed), 258, 12, None), (cases[0][0], 257, 10, None)))
    record = {"completed": False, "source": pin(source.encode()), "compiler": identity["provenance"],
              "qualification_runner": pin(Path(__file__).read_bytes()),
              "planned_cases": len(cases), "source_files_verified": len(identity["files"]),
              "current_live_MCP_backend_tested": False, "production_adoption": False,
              "scope": "isolated original official worker and lease API with frozen compiler"}
    save(options.output / "INTENT.json", record)
    worker, service, lease = None, None, None
    try:
        worker = Worker(compiler, options.output, inputs, installation_manifest())
        client = ToolClient(worker.call)
        session = Session(client, prefix="wsp-e16e-exact-actions-v1")
        session.freeze({"schema": "hepta.hia.agent.workload.v2", "foreign_buffer_exports": [{"function": TARGET, "max_buffer_bytes": 65536}],
                        "cases": [{"function": TARGET, "arguments": [{"bytes_hex": raw.hex()}, {"byte_length": extent, "fill_byte": 165}],
                                   "expected": {"status": "returned", "values": [status]}} for raw, extent, status, answer in cases],
                        "warmup_iterations": 0, "repetitions": 1}, budget={"max_candidates": 2})
        baseline = session.import_program(source, format="hia-asm.v1")
        candidate = session.import_program(source, format="hia-asm.v1")
        checked = session.verify(candidate)
        base_build = session.emit(baseline)
        build = session.emit(candidate, receipts=[checked["verification_receipt"]])
        encoded = session.encoding(candidate, build)
        assert encoded["checks"][0]["status"] == "proved"
        receipts = [checked["verification_receipt"], encoded["verification_receipt"]]
        evaluated = session.evaluate(base_build, build, receipts=receipts)
        assert evaluated["outcome"] == "unchanged" and evaluated["planned_workload_complete"]
        slot = "wsp-e16e-exact-actions-v1/isolated-qualification"
        adopted = client.result("hia_adopt", session.arguments(target_slot=slot, expected_current={"generation": "0", "epoch": "0"},
                                candidate_artifact=build["native_artifact"], evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
        service = HIAAgentService(str(worker.state), artifact_roots=(str(inputs),))
        lease = service.acquire_slot(slot)
        record["invocations"] = []
        for raw, extent, expected_status, expected_answer in cases:
            record["may_be_in_flight"] = True
            reply = service.invoke_lease(lease, TARGET, [{"bytes_hex": raw.hex()}, {"byte_length": extent, "fill_byte": 165}])
            assert reply["termination_confirmed"] is True
            record["may_be_in_flight"] = False
            assert reply["status"] == "returned" and reply["values"] == [expected_status]
            assert reply["artifact"] == lease["artifact"] and reply["generation"] == lease["generation"]
            bodies = [service.store.get(entry["artifact"])[0] for entry in reply["buffers"]]
            assert bodies[0] == raw and len(bodies[1]) == extent
            assert bodies[1] == bytes([165]) * extent if expected_status else bodies[1][:2] == expected_answer
            record["invocations"].append({"input": pin(raw), "output": pin(bodies[1]), "status": expected_status,
                                          "selected_and_ties": None if expected_status else list(bodies[1][:2])})
        assert service.release_slot(lease)["released"] is True
        try:
            service.invoke_lease(lease, TARGET, [{"bytes_hex": cases[0][0].hex()}, {"byte_length": 258}])
        except AgentRejected as error:
            assert error.code == "E_HIA_LEASE"
        else:
            raise AssertionError("released lease executed")
        record.update(completed=True, released_lease_refused=True, evaluation=evaluated, adoption=adopted,
                      native_artifact=lease["artifact"], generation=lease["generation"])
        lease = None
    except Exception as error:
        record.update(error_type=type(error).__name__, error=str(error), error_code=getattr(error, "code", None))
    finally:
        if lease is not None and not record.get("may_be_in_flight", False):
            record["released_after_error"] = service.release_slot(lease)["released"]
        if service is not None:
            service.close()
        children_after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(formal_worker_calls=0 if worker is None else worker.sequence,
                      CPU_seconds=time.process_time() - cpu_started, wall_seconds=time.monotonic() - started,
                      child_CPU_seconds=children_after.ru_utime + children_after.ru_stime - children_before.ru_utime - children_before.ru_stime)
        save(options.output / "RESULT.json", record)
        print(json.dumps({name: value for name, value in record.items() if name not in ("invocations", "evaluation", "adoption")}, sort_keys=True))
    return 0 if record["completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
