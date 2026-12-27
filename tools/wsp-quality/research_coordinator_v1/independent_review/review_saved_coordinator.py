#!/usr/bin/env python3
"""Read-only review of existing coordinator evidence. Never imports its code."""
import argparse
import hashlib
import json
import pathlib
import stat
import struct
import time


def identity(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(); parser.add_argument("--source", required=True); parser.add_argument("--out", required=True)
    args = parser.parse_args(); start_cpu, start_wall = time.process_time(), time.monotonic()
    root = pathlib.Path(args.source); pins = {}
    def read(name):
        data = (root/name).read_bytes(); pins[name] = identity(data); return data
    def obj(name):
        return json.loads(read(name))
    frozen_raw = read("FROZEN_PROTOCOL.private.json"); frozen = json.loads(frozen_raw)
    for name, pin in frozen["files"].items():
        assert identity(read(name)) == pin, name
    for name, pin in frozen["inputs"].items():
        assert identity(read("inputs/" + name)) == pin, name
    dependencies_raw = read("DEPENDENCIES.json"); dependencies = json.loads(dependencies_raw)
    for name, pin in dependencies["files"].items():
        assert identity(read(name)) == pin
    parent = read("inputs/CURRENT_CANDIDATE.safetensors")
    child = read("inputs/ONE_SCORER_BIT_ENGINEERING_TARGET.safetensors")
    elf = read("inputs/PARAMETER_TRANSACTION.so")
    assert identity(parent) == {"bytes":9988,"sha256":"94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"}
    assert identity(child) == {"bytes":9988,"sha256":"2c8fe319f7e16c7848374eea6a8cbb073ecb0d9729daa2c9efdea6a82e781a3b"}
    assert identity(elf) == {"bytes":17832,"sha256":"e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c"}
    assert 8 + struct.unpack("<Q", parent[:8])[0] == 472 and parent[:736] == child[:736]
    changed = [i for i, (a,b) in enumerate(zip(parent,child)) if a != b]
    assert changed == [736] and parent[736] ^ child[736] == 1
    assert all(int.from_bytes(data[i:i+4],"little") & 0x7f800000 != 0x7f800000
               for data in (parent,child) for i in range(472,9988,4))
    header = json.loads(parent[8:472])
    assert header["model.scorer.1.A"] == {"dtype":"F32","shape":[2,768],"data_offsets":[264,6408]}
    result = obj("qualification_v1/RESULT.public.json")
    assert result["source_protocol"] == identity(frozen_raw)
    assert int(frozen["frozen_ns"]) < int(result["started_ns"]) < int(result["finished_ns"])
    ledger = obj("qualification_v1/COMMAND_LEDGER.private.json")
    assert len(ledger) == 11 and result["CLI_invocations"] == 11 and result["leaf_cases"] == 3
    calls = {"parameter":0,"quality":0,"model_forward":0}
    for i, row in enumerate(ledger,1):
        name = row["name"]; assert name.startswith(f"{i:02d}_")
        invocation = obj("qualification_v1/commands/" + name + ".invocation.private.json")
        assert invocation == row
        stdout = read("qualification_v1/commands/" + name + ".stdout.private.json")
        stderr = read("qualification_v1/commands/" + name + ".stderr.private.log")
        assert identity(stdout) == row["stdout"] and identity(stderr) == row["stderr"] and stderr == b""
        response = json.loads(stdout); assert response == row["response"] and response["quality_proved"] is False
        assert row["exit_code"] == (3 if i in (8,11) else 0)
        if i in (8,11):
            assert response["status"] == "rejected"
            assert response["error"]["code"] == ("StaleGeneration" if i == 8 else "WrongModel")
        else:
            assert response["status"] == "completed"
        assert response["native_calls_this_invocation"] == {"parameter":2 if i == 5 else 0,"quality":0,"model_forward":0}
        for k in calls: calls[k] += response["native_calls_this_invocation"][k]
    assert calls == result["native_calls"] == {"parameter":2,"quality":0,"model_forward":0}
    workspace = "qualification_v1/valid_workspace/"
    marker = obj(workspace + "RESEARCH_WORKSPACE.json")
    state = obj(workspace + "COORDINATOR_STATE.json")
    assert marker["parent"] == identity(parent) and marker["candidate"] == identity(child)
    assert marker["dependencies"] == identity(dependencies_raw)
    assert marker["research_only"] is True and marker["promotion_supported"] is False
    assert state["workspace_id"] == marker["workspace_id"] and state["generation"] == "1"
    assert state["pending_trial"] is None and len(state["history"]) == 1
    history = state["history"][0]; assert history["outcome"] == "rolled_back_unproved" and history["generation"] == "1"
    assert read(workspace + "CURRENT.safetensors") == parent
    trial = workspace + "trials/" + history["trial"] + "/"
    plan_raw = read(trial + "PLAN.private.json"); plan = json.loads(plan_raw)
    body = dict(plan); del body["plan_id"]
    assert plan["plan_id"] == hashlib.sha256(encoded(body)).hexdigest() == history["plan_id"]
    assert read(workspace + "plans/" + plan["plan_id"] + ".private.json") == plan_raw
    assert plan["workspace_id"] == marker["workspace_id"] and plan["expected_generation"] == "0"
    assert plan["parent"] == identity(parent) and plan["candidate"] == identity(child)
    assert plan["dependencies"] == identity(dependencies_raw) and plan["kernel"] == marker["kernel"]
    assert plan["changed_words"] == plan["changed_bytes"] == 1 and len(plan["patch_words"]) == 1
    word = plan["patch_words"][0]
    assert word["payload_word_index"] == 66 and word["tensor"] == "model.scorer.1.A" and word["tensor_flat_index"] == 0
    assert word["old_f32_le_hex"] == parent[736:740].hex() and word["new_f32_le_hex"] == child[736:740].hex()
    rebuilt = bytearray(parent); rebuilt[736:740] = bytes.fromhex(word["new_f32_le_hex"]); assert bytes(rebuilt) == child
    journal_raw = read(trial + "JOURNAL.json"); journal = json.loads(journal_raw)
    assert journal["phase"] == "rolled_back" and journal["last_recovery_backend"] == "already_parent"
    assert read(trial + "ACTIVE.safetensors") == parent
    for role, data in (("parent",parent),("candidate",child)):
        record = journal[role]; expected = {"file":role + "-" + identity(data)["sha256"] + ".snapshot", **identity(data)}
        assert record == expected and read(trial + record["file"]) == data
        assert stat.S_IMODE((root/trial/record["file"]).stat().st_mode) == 0o400
    co = obj(trial + "COORDINATOR_BINDING.private.json")
    assert co["workspace_id"] == marker["workspace_id"] and co["generation"] == "1" and co["plan_id"] == plan["plan_id"]
    assert co["plan"] == identity(plan_raw) and co["dependencies"] == identity(dependencies_raw)
    assert co["parent"] == identity(parent) and co["candidate"] == identity(child) and co["kernel"] == marker["kernel"]
    hb = obj(trial + "HIA_BINDING.private.json")
    assert hb["transaction_id"] == journal["transaction_id"] and hb["parent_snapshot"] == journal["parent"] and hb["candidate_snapshot"] == journal["candidate"]
    assert hb["parameter_native"] == identity(elf) and hb["quality_evaluated"] is False
    refs = []
    for i, inp, output in ((1,parent,child),(2,child,parent)):
        name = f"HIA_CALL_{i:04d}.private.json"; raw = read(trial + name); call = json.loads(raw)
        refs.append({"file":name,**identity(raw)})
        assert call["sequence"] == i and call["operation"] == ("forward" if i==1 else "inverse")
        assert call["native_sha256"] == identity(elf)["sha256"] and call["native_symbol"] == marker["kernel"]["symbol"]
        assert call["adapter_invocation_id"] == hb["adapter_invocation_id"]
        assert call["transaction_id"] == (None if i==1 else journal["transaction_id"])
        assert call["packed_status"] == call["abi_status"] == call["core_status"] == 0
        assert call["input_artifact"] == identity(inp) and call["output_artifact"] == identity(output)
        assert call["expected_words"] == identity(inp[472:]) and call["replacement_words"] == identity(output[472:])
        assert call["read_only_inputs_preserved"] is True and call["model_quality_evaluated"] is False
        abi_words = [int(x,16) for x in call["argument_words_hex"]]
        assert len(abi_words)==6 and abi_words[1::2] == [9988,9516,9516]
        intervals = [(abi_words[j],abi_words[j]+abi_words[j+1]) for j in (0,2,4)]
        assert all(0<a<b<=1<<64 for a,b in intervals)
        assert all(max(a,c)>=min(b,d) for j,(a,b) in enumerate(intervals) for c,d in intervals[:j])
    assert hb["forward_native_receipt"] == refs[0]
    decision = obj(trial + "QUALITY_DECISION.private.json")
    assert decision["transaction_id"] == journal["transaction_id"] and decision["state"] == "unproved_missing_evidence"
    assert decision["decision"] == "rollback_required_quality_unproved" and decision["quality_proved"] is False
    saved = obj(trial + "CLI_RESULT.private.json")
    assert saved["plan_id"] == plan["plan_id"] and saved["generation"] == "1"
    assert saved["native_receipt_files"] == refs and saved["journal"] == identity(journal_raw)
    assert saved["native_calls"] == calls and saved["active"] == identity(parent)
    assert saved["native_inverse_publication"]["backend"] == "provided_exact_parent"
    assert saved["native_inverse_publication"]["active_changed"] is True
    events = [json.loads(line) for line in read(trial + "EVENTS.jsonl").splitlines()]
    assert [x["event"] for x in events] == ["prepared","hia_backend_bound","published","coordinator_quality_unproved","parent_restored","parent_restored"]
    assert all(x["transaction_id"] == journal["transaction_id"] for x in events if "transaction_id" in x)
    assert events[3]["decision"] == decision and events[3]["plan_id"] == plan["plan_id"]
    assert events[4]["backend"] == "provided_exact_parent" and events[4]["active_changed"] is True
    assert events[5]["backend"] == "already_parent" and events[5]["active_changed"] is False
    wrong = "qualification_v1/wrong_model_workspace/"
    wrong_state = obj(wrong + "COORDINATOR_STATE.json")
    assert wrong_state["generation"] == "0" and wrong_state["history"] == [] and wrong_state["pending_trial"] is None
    assert read(wrong + "CURRENT.safetensors") == child and list((root/wrong/"trials").iterdir()) == []
    cost = obj("COMPLETE_PROCESS_COST.public.json")
    assert cost["exit_code"] == 0 and cost["CPU_total_seconds"] == 1.639101
    report = {"schema":"hepta.wsp.coordinator-independent-saved-review.v1","status":"saved_evidence_consistent",
        "source_pins":dependencies["files"],"original_inputs_verified":3,"source_freeze_members_verified":len(frozen["files"]),
        "CLI_invocations_read":11,"actual_saved_native_receipts_read":2,"snapshot_files_byte_checked":2,
        "events_read":6,"bound_plan_single_word_rebuilt_exactly":True,"all9988_restored_bytes_verified":True,
        "coordinator_generation_binding_in_saved_actual_evidence":True,"quality_status":"unproved_missing_evidence",
        "external_negative_and_positive_quality_handling_reviewed_statically_only":True,
        "new_native_calls":0,"new_model_calls":0,"new_worlds":0,"new_fault_injection":0,
        "before_after_inode_and_mtime_raw_pairs_retained":False,
        "independent_review_scope":"reads original raw receipts and complete files, does not replay native operations or producer review code",
        "open_verifier_scope_finding":"CLI verify does not validate COORDINATOR_BINDING or HIA_BINDING, receipt transaction/invocation IDs, or saved receipt/journal hash references; actual saved bindings were independently checked here",
        "original_cost_scope":{"complete_qualifier_plus_waited_CLI_CPU_seconds":cost["CPU_total_seconds"],"wall_seconds":cost["wall_seconds"],"not_remeasured":True},
        "review_CPU_seconds":time.process_time()-start_cpu,"review_wall_seconds":time.monotonic()-start_wall,
        "read_file_identity_inventory":pins}
    # Paths are component-relative; no observed tensor words or host paths are emitted.
    with pathlib.Path(args.out).open("x") as stream:
        json.dump(report,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({k:report[k] for k in ("status","CLI_invocations_read","actual_saved_native_receipts_read","review_CPU_seconds","review_wall_seconds")}))


if __name__ == "__main__":
    main()
