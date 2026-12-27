"""Read saved F32 lifecycle receipts and full files; never run recovery or native code."""
import argparse
import json
from pathlib import Path
import stat
import time
from review_memory import CURRENT, TARGET, HISTORICAL, NATIVE, bound, identity

RECOVERY = "22933aded875c129c404896233b7b33042e9a5aa66d0fd83fd0c4ecc9a001d8e"
RESULT = "de2e5704ae98f4ff4c5b20890236b326a3a30468397f700d691894e08a0b6e9d"


def jread(path, digest=None):
    return json.loads(bound(path, digest))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    cpu, wall = time.process_time(), time.monotonic()
    root, qualification = args.root, args.root / "qualification_v1"
    result_raw = bound(qualification / "RESULT.public.json", RESULT)
    original = json.loads(result_raw)
    current = bound(root / "inputs/CURRENT_CANDIDATE.safetensors", CURRENT)
    target = bound(root / "inputs/SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors", TARGET)
    historical = bound(root / "inputs/RECORDED_PARENT_FOUR_SCORER.safetensors", HISTORICAL)
    bound(root / "inputs/PARAMETER_TRANSACTION.so", NATIVE)
    bound(root / "transaction_recovery.py", RECOVERY)
    for name, expected in original["source_pins"].items():
        assert identity(bound(root / name)) == expected, name
    for name, expected in original["inputs"].items():
        assert identity(bound(root / "inputs" / name)) == expected
    assert identity(bound(qualification / "PROTOCOL.public.json")) == original["protocol"]
    protocol = jread(qualification / "PROTOCOL.public.json")
    assert protocol["source_pins"] == original["source_pins"] and protocol["inputs"] == original["inputs"]
    dependency = jread(root / "FROZEN_DEPENDENCIES.json")
    for name, expected in dependency["files"].items():
        assert identity(bound(root / name)) == expected
    old, new = current[472:], target[472:]
    directories = ["01_normal", "02_exception", "03_sigkill", "04_expected_mismatch", "05_replacement_nan", "06_protected_ACT_change", "07_historical_four_tensor_length"]
    assert len(original["results"]) == 7
    total_calls, journals, snapshots = 0, 0, 0
    invocation_ids, transaction_ids = set(), set()
    summaries = []
    for number, (name, observed) in enumerate(zip(directories, original["results"])):
        case = qualification / name
        assert observed["passed"] and observed["native_calls"]["quality"] == 0
        assert bound(case / "ACTIVE.safetensors") == current
        assert observed["final_active"] == identity(current)
        calls = sorted(case.glob("HIA_CALL_*.private.json"))
        assert len(calls) == observed["native_calls"]["parameter"] == len(observed["calls"]) == (2 if number == 0 else 1)
        expected, replacement, source, status = old, new, current, 0
        if number == 3:
            changed = bytearray(old);changed[2378*4] ^= 1;expected = bytes(changed);status = 2
        elif number == 4:
            changed = bytearray(new);changed[2378*4:2378*4+4] = (0x7fc00001).to_bytes(4, "little");replacement = bytes(changed);status = 3
        elif number == 5:
            changed = bytearray(new);changed[65*4] ^= 1;replacement = bytes(changed);status = 4
        elif number == 6:
            source = historical;status = 1
        receipts = []
        for index, path in enumerate(calls):
            receipt_raw = bound(path)
            receipt = json.loads(receipt_raw)
            recorded = observed["calls"][index]
            assert recorded["receipt"] == {"file": path.name, **identity(receipt_raw)}
            assert receipt["sequence"] == index + 1
            assert receipt["native_sha256"] == NATIVE and receipt["native_symbol"] == "wsp_f32_laya2379_transaction"
            assert receipt["operation"] == ("forward" if index == 0 else "inverse")
            assert receipt["recorded_unix_ns"] >= protocol["frozen_unix_ns"]
            assert receipt["model_quality_evaluated"] is False and receipt["read_only_inputs_preserved"] is True
            if index == 1:
                assert number == 0
                source, expected, replacement, status = target, new, old, 0
            after = source if status else (target if index == 0 else current)
            assert receipt["packed_status"] == status and receipt["abi_status"] == 0 and receipt["core_status"] == status
            assert receipt["input_artifact"] == identity(source)
            assert receipt["output_artifact"] == identity(after)
            assert receipt["expected_words"] == identity(expected) and receipt["replacement_words"] == identity(replacement)
            arguments = [int(word, 16) for word in receipt["argument_words_hex"]]
            assert len(arguments) == 6 and arguments[1::2] == [len(source), len(expected), len(replacement)]
            assert all(0 < arguments[i] < 2**64-arguments[i+1] for i in (0, 2, 4))
            for i, k in ((0, 2), (0, 4), (2, 4)):
                assert arguments[i]+arguments[i+1] <= arguments[k] or arguments[k]+arguments[k+1] <= arguments[i]
            receipts.append(receipt)
            total_calls += 1
        assert len({row["adapter_invocation_id"] for row in receipts}) == 1
        assert receipts[0]["adapter_invocation_id"] not in invocation_ids
        invocation_ids.add(receipts[0]["adapter_invocation_id"])
        assert receipts[0]["transaction_id"] is None
        if number < 3:
            journal_raw = bound(case / "JOURNAL.json")
            journal = json.loads(journal_raw)
            assert identity(journal_raw) == observed["journal_identity"] and journal["phase"] == "rolled_back"
            transaction_id = journal["transaction_id"]
            assert transaction_id not in transaction_ids
            transaction_ids.add(transaction_id)
            for role, data in (("parent", current), ("candidate", target)):
                descriptor = journal[role]
                assert descriptor == {"file": role+"-"+identity(data)["sha256"]+".snapshot", **identity(data)}
                path = case / descriptor["file"]
                assert bound(path) == data and stat.S_IMODE(path.stat().st_mode) == 0o400
                snapshots += 1
            binding_raw = bound(case / "HIA_BINDING.private.json")
            binding = json.loads(binding_raw)
            assert identity(binding_raw) == observed["native_binding_identity"]
            assert binding["transaction_id"] == transaction_id
            assert binding["adapter_invocation_id"] == receipts[0]["adapter_invocation_id"]
            assert binding["journal_owner_source_sha256"] == RECOVERY
            assert binding["parent_snapshot"] == journal["parent"] and binding["candidate_snapshot"] == journal["candidate"]
            assert binding["forward_native_receipt"] == {"file": calls[0].name, **identity(bound(calls[0]))}
            assert binding["quality_evaluated"] is False and binding["complete_historical_parent_claimed"] is False
            assert binding["parameter_native"] == original["inputs"]["PARAMETER_TRANSACTION.so"]
            events_raw = bound(case / "EVENTS.jsonl")
            assert identity(events_raw) == observed["events_identity"]
            events = [json.loads(line) for line in events_raw.splitlines()]
            assert all(event["transaction_id"] == transaction_id for event in events)
            assert [event["event"] for event in events] == observed["events"]
            restored = [event for event in events if event["event"] == "parent_restored"]
            if number == 0:
                assert receipts[1]["transaction_id"] == transaction_id
                assert [event["backend"] for event in restored] == ["provided_exact_parent", "already_parent"]
                assert [event["active_changed"] for event in restored] == [True, False]
                reversal = jread(case / "ENGINEERING_REVERSAL.json")
                assert reversal["transaction_id"] == transaction_id and reversal["decision"] == "rollback_required_by_qualification_protocol"
                assert all(reversal[field] is False for field in ("quality_evaluated", "quality_gate_called", "statistical_evidence_supplied", "deployment_authorized"))
            else:
                assert len(restored) == 1 and restored[0]["backend"] == "host_snapshot" and restored[0]["active_changed"] is True
            if number == 2:
                crash = jread(case / "AFTER_SIGKILL.private.json")
                recovery = jread(case / "RESTART_RECOVERY.private.json")
                assert crash["owned_child_exit"] == -9 and crash["active"] == identity(target)
                assert crash["journal"]["phase"] == "prepared" and crash["journal"]["transaction_id"] == transaction_id
                assert crash["ready"]["transaction_id"] == transaction_id
                assert recovery == observed["restart_recovery"]
                assert recovery["backend"] == "host_snapshot" and recovery["previous_phase"] == "prepared"
                assert recovery["active"] == identity(current) and recovery["active_changed"] is True
            journals += 1
        else:
            assert not (case / "JOURNAL.json").exists() and not (case / "EVENTS.jsonl").exists()
            assert not list(case.glob("*.snapshot")) and not (case / "HIA_BINDING.private.json").exists()
            assert observed["candidate_was_published"] is False
        summaries.append({"case": name, "saved_parameter_calls": len(calls), "active_full_file_equal_to_current_preimage": True, "saved_journal_bound": number < 3})
    assert total_calls == 8 and journals == 3 and snapshots == 6
    assert original["native_calls"] == {"parameter": 8, "quality": 0}
    assert original["status"] == "passed" and original["model_quality_evaluated"] is False
    cost = jread(root / "QUALIFICATION_PROCESS_COST.public.json")
    assert cost["exit_code"] == 0 and cost["CPU_total_seconds"] >= original["CPU_total_seconds"]
    result = {
        "schema": "hepta.wsp.laya-f32-recovery-independent-durable-review.v1", "passed": True,
        "review_source": identity(Path(__file__).read_bytes()), "shared_read_helpers": identity(Path(__file__).with_name("review_memory.py").read_bytes()),
        "original_result": identity(result_raw), "native_sha256": NATIVE, "recovery_source_sha256": RECOVERY,
        "saved_parameter_call_receipts_checked": total_calls, "saved_quality_calls": 0,
        "complete_active_files_checked": 7, "bound_journals_checked": journals, "full_snapshots_checked": snapshots,
        "case_summaries": summaries,
        "saved_native_inverse_and_host_publication": 1, "saved_host_snapshot_recoveries": 2, "saved_prepublication_rejections": 4,
        "original_harness_CPU_seconds": original["CPU_total_seconds"], "original_complete_process_CPU_seconds": cost["CPU_total_seconds"],
        "new_native_calls": 0, "new_recovery_invocations": 0, "new_SIGKILL_injections": 0, "new_model_calls": 0, "new_worlds": 0,
        "scope": ["Reads original saved receipts, journal/event ownership, immutable snapshots and all current 9988-byte ACTIVE files; no execution of the reviewed backend, recovery layer or native ELF.", "Normal inverse produces the exact current preimage in native memory, then the host journal layer persists it. Exception and SIGKILL paths use explicit host snapshot fallback.", "Historical child exit and prior memory state are saved source-bound observations, not new observations of past process memory.", "Same-owner cooperating writers, valid fsync/filesystem behavior and the declared live-buffer contract remain assumptions; no arbitrary power-loss, hostile-owner or whole-HIA persistence proof.", "Diagnostic scorer-parent/ACT-current target; not the complete historical parent and no model-quality approval."],
        "CPU_seconds": time.process_time()-cpu, "wall_seconds": time.monotonic()-wall,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x") as stream:json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"passed": True, "saved_parameter_calls": 8, "CPU_seconds": result["CPU_seconds"], "result": identity(args.out.read_bytes())}))


if __name__ == "__main__":
    main()
