"""Read retained Laya durable evidence without executing a model or native kernel."""
import argparse
import hashlib
import json
import stat
import time
from pathlib import Path


def pin(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    start, cpu = time.monotonic(), time.process_time()
    w = args.work.resolve(strict=True)
    root = w / "qualification_v1"
    result = json.loads((root / "RESULT.public.json").read_bytes())
    protocol = json.loads((root / "PROTOCOL.public.json").read_bytes())
    assert result["protocol"] == pin(root / "PROTOCOL.public.json")
    assert result["source_pins"] == protocol["source_pins"]
    for name, identity in result["source_pins"].items():
        assert pin(w / name) == identity
    for name, identity in result["inputs"].items():
        assert pin(w / "inputs" / name) == identity
    current = (w / "inputs/CURRENT_CANDIDATE.safetensors").read_bytes()
    diagnostic = (w / "inputs/SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors").read_bytes()
    native = result["inputs"]["PARAMETER_TRANSACTION.so"]["sha256"]
    statuses = [0, 0, 0, 0, 2, 3, 4, 1]
    observations, journals, reversals = [], 0, 0
    for case in sorted(p for p in root.iterdir() if p.is_dir()):
        assert (case / "ACTIVE.safetensors").read_bytes() == current
        assert stat.S_IMODE(case.stat().st_mode) == 0o700
        journal_file = case / "JOURNAL.json"
        calls = []
        for file in sorted(case.glob("HIA_CALL_*.private.json")):
            row = json.loads(file.read_bytes())
            assert row["native_sha256"] == native and row["native_symbol"] == "wsp_f32_laya2379_transaction"
            assert row["packed_status"] == (row["abi_status"] << 32) + row["core_status"]
            assert len(row["argument_words_hex"]) == 6
            assert row["model_quality_evaluated"] is False
            assert row["read_only_inputs_preserved"] is True
            if row["packed_status"] != 0:
                assert row["output_artifact"] == row["input_artifact"]
            else:
                expected = diagnostic if row["operation"] == "forward" else current
                assert row["output_artifact"] == {"bytes": len(expected), "sha256": hashlib.sha256(expected).hexdigest()}
            calls.append((file, row))
            observations.append(row)
        if journal_file.exists():
            journals += 1
            j = json.loads(journal_file.read_bytes())
            assert j["phase"] == "rolled_back"
            for role, expected in (("parent", current), ("candidate", diagnostic)):
                snap = case / j[role]["file"]
                assert snap.read_bytes() == expected
                assert stat.S_IMODE(snap.stat().st_mode) == 0o400
                assert pin(snap) == {k: j[role][k] for k in ("bytes", "sha256")}
            binding = json.loads((case / "HIA_BINDING.private.json").read_bytes())
            assert binding["transaction_id"] == j["transaction_id"]
            assert binding["quality_evaluated"] is False and binding["complete_historical_parent_claimed"] is False
            assert binding["parameter_native"] == result["inputs"]["PARAMETER_TRANSACTION.so"]
            forward = binding["forward_native_receipt"]
            assert pin(case / forward["file"]) == {k: forward[k] for k in ("bytes", "sha256")}
            row = json.loads((case / forward["file"]).read_bytes())
            assert row["adapter_invocation_id"] == binding["adapter_invocation_id"]
            assert row["output_artifact"] == {k: j["candidate"][k] for k in ("bytes", "sha256")}
            events = [json.loads(line) for line in (case / "EVENTS.jsonl").read_bytes().splitlines()]
            assert all(e["transaction_id"] == j["transaction_id"] for e in events)
        else:
            assert len(calls) == 1 and calls[0][1]["packed_status"] in (1, 2, 3, 4)
            assert not list(case.glob("*.snapshot"))
            assert not (case / "EVENTS.jsonl").exists()
        decision = case / "ENGINEERING_REVERSAL.json"
        if decision.exists():
            reversals += 1
            d = json.loads(decision.read_bytes())
            assert d["decision"] == "rollback_required_by_qualification_protocol"
            assert all(d[k] is False for k in ("quality_evaluated", "quality_gate_called",
                                               "statistical_evidence_supplied", "deployment_authorized"))
    assert [r["packed_status"] for r in observations] == statuses
    assert len(observations) == 8 and journals == 3 and reversals == 1
    killed = json.loads((root / "03_sigkill/AFTER_SIGKILL.private.json").read_bytes())
    recovered = json.loads((root / "03_sigkill/RESTART_RECOVERY.private.json").read_bytes())
    assert killed["owned_child_exit"] == -9 and killed["journal"]["phase"] == "prepared"
    assert killed["active"] == result["inputs"]["SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors"]
    assert recovered["backend"] == "host_snapshot" and recovered["previous_phase"] == "prepared"
    assert recovered["active"] == result["inputs"]["CURRENT_CANDIDATE.safetensors"]
    normal = result["results"][0]
    assert [r["backend"] for r in normal["recoveries"]] == ["provided_exact_parent", "already_parent"]
    assert normal["recoveries"][0]["active_changed"] is True
    assert normal["recoveries"][1]["active_changed"] is False
    report = {"schema": "hepta.wsp.laya-f32-durable-retained-evidence-review.v1",
              "status": "passed", "independent_reviewer": False,
              "actual_native_calls_reexecuted": 0, "model_or_world_calls": 0,
              "native_receipts_checked": 8, "journals_and_snapshot_pairs_checked": 3,
              "all_final_original_candidate_bytes_equal": True,
              "engineering_reversal_records_checked": 1,
              "actual_SIGKILL_and_fresh_recovery_receipts_checked": True,
              "normal_native_inverse_then_idempotent_host_check_distinguished": True,
              "source_pins_and_inputs_match_freeze": True,
              "result": pin(root / "RESULT.public.json"),
              "source": pin(Path(__file__)),
              "scope_limits": ["saved evidence review, not rerunning native or filesystem faults",
                               "no quality approval or complete historical parent claim",
                               "cooperating Linux writers and filesystem/loader/hardware assumptions remain",
                               "not all possible crash windows or arbitrary power-loss proof"],
              "CPU_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - start}
    assert not args.out.exists()
    args.out.write_text(json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
