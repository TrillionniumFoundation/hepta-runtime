"""Read the completed finite native diagnostic; never execute its artifacts."""
from pathlib import Path
import hashlib
import json
import sys


def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def main():
    root = Path(sys.argv[1])
    run = root / "members/hia-entry-environment-boundaries/runtime-entry-environment-controls-v1/run"
    result = json.loads((run / "RESULT.json").read_bytes())
    intent = json.loads((run / "OBSERVATION-INTENT.json").read_bytes())
    owner = json.loads((run / "OWNER.json").read_bytes())
    archive = (root / "ORIGINAL.zip").read_bytes()
    assert digest(archive)["bytes"] == 4740246
    assert digest(archive)["sha256"] == "888c854226867ba47d9312fb113bc82e159a27045c22b175dad6591dd8d371a1"
    assert result["passed"] is True and result["product_qualification_passed"] is False
    assert result["initial"] == result["terminal_inputs"]
    assert len(result["cases"]) == len(intent["cases"]) == 11
    rows = []
    for index, (case, planned) in enumerate(zip(result["cases"], intent["cases"])):
        assert case["name"] == planned["name"]
        assert case["expected_started"] == planned["expected_started"]
        directory = run / f"case-{index:02}-{case['name']}"
        for name, pin in case["inventory"].items():
            raw = (directory / name).read_bytes()
            assert len(raw) == pin["bytes"] and hashlib.sha256(raw).hexdigest() == pin["sha256"]
        assert json.loads((directory / "RESULT.json").read_bytes()) == case
        request = json.loads((directory / "state/jobs/job/request.json").read_bytes())
        assert request["env"] == planned["request"]
        trace = (directory / "entry.trace").read_bytes()
        assert digest(trace)["sha256"] == case["trace"]["sha256"]
        assert len(trace) == case["trace"]["bytes"]
        expected = planned["expected_started"]
        assert case["started_json"] == case["child_started"] == case["native_supervisor_exec_succeeded"] == expected
        assert case["entry_launch_exec_succeeded"] == planned["expected_entry_launch"]
        assert case["returncode"] == (0 if expected else 65)
        job = directory / "state/jobs/job"
        if expected:
            raw_exit = (job / "exit.json").read_bytes()
            terminal = json.loads(raw_exit)
            witness = json.loads((job / "exit.witness.json").read_bytes())
            assert terminal == case["terminal"] and witness == case["witness"]
            assert witness["exit_sha256"] == hashlib.sha256(raw_exit).hexdigest()
            for key in ("job_id", "launch_nonce"):
                assert terminal[key] == request[key] == witness[key]
            assert type(terminal["terminal_publication_protocol"]) is int
            assert terminal["terminal_publication_protocol"] == witness["terminal_publication_protocol"] == 1
            assert terminal["exit_code"] == 0 and terminal["timed_out"] is False and terminal["cancelled"] is False
            assert terminal["output_complete"] is True and terminal["output_durable"] is True
            for stream in ("stdout", "stderr"):
                data = (job / f"{stream}.log").read_bytes()
                assert len(data) == terminal["log_bytes"][stream]["seen"] == terminal["log_bytes"][stream]["stored"] == 0
                assert terminal["log_eof"][stream] is True and terminal["log_synced"][stream] is True
                assert terminal["log_truncated"][stream] is False and terminal["log_errors"][stream] is None
        else:
            assert case["terminal"] is None and case["witness"] is None
            for name in ("started.json", "child.json", "exit.json", "exit.witness.json", "native-exit.bin"):
                assert not (job / name).exists()
        rows.append({key: case[key] for key in (
            "name", "returncode", "elapsed_ns", "inherited_count", "request_count",
            "entry_launch_exec_succeeded", "native_supervisor_exec_succeeded",
            "started_json", "child_started", "expected_started",
        )})
    assert owner["status"] == "OWNED_PROCESS_COMPLETED" and owner["returncode"] == 0 and owner["timed_out"] is False
    cleanup = owner["cleanup"]
    assert cleanup["complete"] is True and cleanup["observed_echild"] is True and cleanup["leader_reaped"] is True
    assert cleanup["deadline_exceeded"] is False and cleanup["remaining_direct_children"] == [] and cleanup["errors"] == []
    assert owner["qualification_seconds"] == 120 and owner["cleanup_seconds"] == 3
    review = {
        "schema": "hia.original-environment-boundary-independent-readback.v1",
        "artifact_id": 15870777054, "archive": digest(archive),
        "originals": {name: digest((run / name).read_bytes()) for name in (
            "RESULT.json", "OWNER.json", "OWNER-READBACK.json", "OBSERVATION-INTENT.json")},
        "cases": rows, "all_case_inventories_full_bytes": True,
        "all_exit_witness_output_bindings": True,
        "initial_terminal_role_source_physical_equal": True, "owner": owner,
        "new_native_executions_by_reader": 0, "original_business_job_replayed": False,
        "product_qualification_passed": False,
        "scope": "Eleven declared synthetic environments through unchanged native roles; the original business job is not retroactively settled.",
        "prior_reader_failure": "The first read-only join expected terminal_publication_protocol in a manually authored fixture request. That field is absent there; the original terminal and witness independently both contain protocol 1. This reader binds their protocol and the request job_id/launch_nonce without changing any artifact.",
    }
    raw = (json.dumps(review, sort_keys=True, indent=2) + "\n").encode()
    (root / "REVIEW.json").write_bytes(raw)
    checkpoint = Path(__file__).resolve().parent / "completed-readback"
    checkpoint.mkdir(exist_ok=False)
    for name in ("RESULT.json", "OWNER.json", "OWNER-READBACK.json", "OBSERVATION-INTENT.json"):
        (checkpoint / name).write_bytes((run / name).read_bytes())
    (checkpoint / "REVIEW.json").write_bytes(raw)
    (checkpoint / "READBACK.json").write_bytes((root / "READBACK.json").read_bytes())
    print(json.dumps({"all_case_originals_validated": True, "cases": rows,
                      "review": digest(raw), "checkpoint": str(checkpoint)}, indent=2))


if __name__ == "__main__":
    main()
