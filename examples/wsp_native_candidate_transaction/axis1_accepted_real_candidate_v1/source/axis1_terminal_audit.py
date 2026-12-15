# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""A second host byte audit of returned transcripts. Executes no kernel or graph."""
import copy
import gzip
import io
import json
import struct
from axis1_io import need, parse, canonical, identity, sha, checked_read, read_current, word, MiB

def model(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        body = stream.read(16*MiB+1)
    need(len(body) <= 16*MiB, "bounded complete checkpoint")
    m = parse(body)
    need(m["schema"] == "joint-policy-v1" and m["head_dimensions"] == [85,48,4]
         and m["public_dimensions"] == 43, "fixed complete checkpoint schema")
    w,b = m["network"]["w2"],m["network"]["b2"]
    need(len(w) == len(b) == 4 and all(len(row) == 48 for row in w), "196-word physical schema")
    payload = b"".join(word(x) for row,bias in zip(w,b,strict=True) for x in [*row,bias])
    text = json.dumps(m,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    return m,text,payload

def audit(output,binding):
    complete_path = output/"COMPLETE.json"
    raw_complete = read_current(complete_path,MiB)
    need(len(raw_complete) <= MiB, "bounded transaction COMPLETE")
    complete = parse(raw_complete)
    manifest_raw = checked_read(output/"MANIFEST.json",complete["manifest"],MiB)
    result_raw = checked_read(output/"RESULTS.json",complete["results"],MiB)
    manifest,result = parse(manifest_raw),parse(result_raw)
    need(complete["status"] == result["status"] == "PASS_ACCEPTED_AXIS1_NATIVE_RESTORATION",
         "whole terminal result linkage")
    files = manifest["files"]
    need(len(files) <= 128 and set(files) ==
         {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()}
         - {"MANIFEST.json","COMPLETE.json"}, "exact complete child output member set")
    raw = {}
    for name,pin in files.items():
        data = checked_read(output/name,pin,32*MiB)
        # Retain only private native and container/identity bytes for this audit.
        if name.startswith("private/native/") or name.startswith("private/artifacts/") or name in (
            "private/STORED_WORD_EDIT_FACTS.json","CONTROL_HISTORY.json","FROZEN_OBJECTIVE_RECOMPUTATION.json",
            "private/CONTROL_RECEIPTS.json","private/ACCEPTED_LOCAL_NATIVE_STATE.bin",
            "ACCEPTED_LOCAL_HANDLE.json"):
            raw[name] = data
    need(sum(p["bytes"] for p in files.values()) == manifest["bytes"], "complete child byte total")
    ledger = [parse(line) for line in raw["private/native/NATIVE_LEDGER.jsonl"].splitlines()]
    need(len(ledger) == 26, "exact thirteen reserve/return pairs")
    expected = [("controller",i) for i in (1,2,3)] + [("patch",1)] + [
        ("controller",i) for i in (4,5,6,7,8,9,10)] + [("patch",2),("controller",11)]
    traces = {}
    upper = {"controller":0,"patch":0}
    returned = dict(upper)
    for index,(kind,number) in enumerate(expected):
        before,after = ledger[2*index:2*index+2]
        call = kind+"_"+str(number).zfill(2)
        upper[kind] += 1
        returned[kind] += 1
        need(before["event"] == "before_native" and after["event"] == "native_returned"
             and before["id"] == after["id"] == call and before["kind"] == after["kind"] == kind
             and before["upper_bound"] == upper and after["returned"] == returned,
             "exact durable call order and counters")
        trace_raw = raw["private/native/"+call+".json"]
        need(identity(trace_raw) == after["transcript"], "full returned transcript identity")
        t = parse(trace_raw)
        need(type(t["status_u64"]) is int and t["status_u64"] ==
             (800 if kind == "controller" else 1568), "complete64-bit native return value")
        traces[call] = t
    need(upper == returned == result["native_returned"] == result["native_counts_upper"]
         == {"controller":11,"patch":2}, "whole native call budget")

    before_container = raw["private/artifacts/parent_original.bin"]
    staged_container = raw["private/artifacts/candidate_staged.bin"]
    restored_container = raw["private/artifacts/returned_parent.bin"]
    original = checked_read(binding["originals"]["B/private/ORIGINAL_A.json.gz"]["path"],
                            binding["parent"]["gzip"],MiB)
    need(before_container == restored_container == original, "every original gzip byte restored")
    need(identity(staged_container) == binding["candidate"]["gzip"], "entire staged candidate retained gzip")
    pm,pc,payload = model(original)
    cm,cc,candidate_payload = model(staged_container)
    need(identity(pc) == binding["parent"]["canonical"]
         and identity(payload) == binding["parent"]["payload"]
         and identity(cc) == binding["candidate"]["canonical"], "independent full model/head binding")
    back = copy.deepcopy(cm)
    back["network"]["b2"][1] = pm["network"]["b2"][1]
    need(json.dumps(back,sort_keys=True,separators=(",",":"),allow_nan=False).encode() == pc,
         "independent outside-one-bias full model identity")
    old_words,new_words = struct.unpack("<196Q",payload),struct.unpack("<196Q",candidate_payload)
    indices = [i for i in range(196) if old_words[i] != new_words[i]]
    need(indices == [97] and f"{new_words[97]:016x}" == "bf8480383956717e",
         "exact physical fixed one-word support")
    forward = b"".join(struct.pack("<QQQ",i,old_words[i],new_words[i]) for i in indices)
    inverse = b"".join(struct.pack("<QQQ",i,new_words[i],old_words[i]) for i in indices)
    for call,base,patch,target in (("patch_01",payload,forward,candidate_payload),
                                   ("patch_02",candidate_payload,inverse,payload)):
        t = traces[call]
        need(t["extents"] == [1568,24,1568]
             and bytes.fromhex(t["base_before_hex"]) == bytes.fromhex(t["base_after_hex"]) == base
             and bytes.fromhex(t["patch_before_hex"]) == bytes.fromhex(t["patch_after_hex"]) == patch
             and bytes.fromhex(t["output_before_hex"]) == b"\xa5"*1568
             and bytes.fromhex(t["output_after_hex"]) == target,
             "actual exact one-word application/inverse and unchanged input buffers")
    old = bytes(800)
    ops = [1,2,3,4,5,6,6,6,7,8,9]
    phases = [1,2,3,4,5,5,5,6,7,9,10]
    masks = [0,0,0,0,0,1,3,7,7,7,7]
    outcomes = [0,0,0,1,0,1,1,1,1,0,1]
    gates = [0,0,0,0,0,1,2,4,0,0,0]
    receipt_offsets = {4:768,6:640,7:672,8:704,11:736}
    for i in range(1,12):
        t = traces["controller_"+str(i).zfill(2)]
        source = bytes.fromhex(t["state_before_hex"])
        evt = bytes.fromhex(t["event_before_hex"])
        actual = bytes.fromhex(t["output_after_hex"])
        need(t["extents"] == [800,768,800] and source == old
             and source == bytes.fromhex(t["state_input_after_hex"])
             and evt == bytes.fromhex(t["event_input_after_hex"])
             and bytes.fromhex(t["output_before_hex"]) == b"\xa5"*800,
             "all controller inputs unchanged and state chain exact")
        expected_header = (int.from_bytes(b"WSPTEV1\0","little"),1,ops[i-1],
                           struct.unpack_from("<Q",old,16)[0],i-1,outcomes[i-1],gates[i-1],1)
        need(len(evt) == 768 and struct.unpack_from("<8Q",evt) == expected_header
             and evt[608:640] == old[608:640], "exact expected event/header/previous receipt")
        if i == 1:
            need(evt[352:544] == bytes(192), "no candidate program before PLAN")
        elif i == 2:
            need(evt[64:352] == old[64:352] and evt[544:608] == old[544:608],
                 "PLAN retains frozen owner/goal/parent")
        else:
            need(evt[64:608] == old[64:608], "all17 bindings remain frozen")
        expected = bytearray(old)
        if i in (1,2):
            expected[64:608] = evt[64:608]
        expected[:64] = struct.pack("<8Q",int.from_bytes(b"WSPTXV1\0","little"),1,phases[i-1],i,
                                    masks[i-1],0,1,0)
        expected[608:640] = evt[640:672]
        if i in receipt_offsets:
            at = receipt_offsets[i]; expected[at:at+32] = evt[640:672]
        parent_triplet = b"".join(bytes.fromhex(x) for x in (sha(original),sha(pc),sha(payload)))
        target_triplet = b"".join(bytes.fromhex(x) for x in (sha(staged_container),sha(cc),sha(candidate_payload)))
        observed = parent_triplet if i in (1,11) else target_triplet if i in (4,6,7,8,9) else bytes(96)
        need(evt[672:768] == observed and actual == bytes(expected), "whole800-byte expected native output")
        old = actual

        need(evt[256:352] == parent_triplet, "each event fixed parent triplet")
        if i >= 2:
            need(evt[352:448] == target_triplet
                 and evt[480:512] == bytes.fromhex(sha(forward))
                 and evt[512:544] == bytes.fromhex(sha(inverse)),
                 "each planned event fixed candidate and exact inverse")
    need(result["gate_status"] == {"1":"PASS","2":"PASS","4":"PASS"}
         and result["final_phase"] == "ROLLED_BACK" and result["failed_gate"] == 0
         and result["restored_words"] == 196 and result["production_adoption"] is False
         and result["accept_local_called"] is True
         and result["accepted_local_observed_before_inverse"] is True
         and result["accepted_handle_cleared_after_inverse"] is True,
         "actual sandbox acceptance then exact restoration")
    accepted_state = raw["private/ACCEPTED_LOCAL_NATIVE_STATE.bin"]
    need(accepted_state == bytes.fromhex(traces["controller_09"]["output_after_hex"]),
         "persisted accepted-local state is the actual ninth native return")
    handle = parse(raw["ACCEPTED_LOCAL_HANDLE.json"])
    need(handle["state_sha256"] == sha(accepted_state)
         and handle["candidate_triplet"] == [sha(staged_container),sha(cc),sha(candidate_payload)]
         and handle["sequence"] == 9 and handle["no_live_pointer"] is True
         and handle["production_adoption"] is False,
         "local accepted handle is exact retained candidate, never a live registry change")
    objective = parse(raw["FROZEN_OBJECTIVE_RECOMPUTATION.json"])
    need(objective["status"] == "LOCAL_RESEARCH_ACCEPT"
         and objective["failed_CVaR_groups"] == []
         and all(objective["gates"].values()), "same original five quality gates pass")
    history = parse(raw["CONTROL_HISTORY.json"])
    need(len(history) == 11 and all(row["transition_returned"] is True for row in history),
         "all eleven returned controller receipts")
    receipts = parse(raw["private/CONTROL_RECEIPTS.json"])
    for i,row in enumerate(history,1):
        t = traces["controller_"+str(i).zfill(2)]
        evt = bytes.fromhex(t["event_before_hex"])
        digest = evt[640:672].hex()
        need(row["receipt_sha256"] == digest and digest in receipts
             and sha(canonical(receipts[digest])) == digest
             and receipts[digest]["request"] == row["intent"],
             "each full host receipt belongs to the native event")
    need(receipts[bytes.fromhex(traces["controller_08"]["event_before_hex"])[640:672].hex()]
         ["details"]["objective_recomputation_sha256"] == sha(raw["FROZEN_OBJECTIVE_RECOMPUTATION.json"]),
         "passed native objective gate binds the actual exact recomputation")
    return {"status":"PASS_PARENT_AUDIT_OF_RETURNED_BYTES", "original_child_manifest":identity(manifest_raw),
        "original_child_results":identity(result_raw), "original_child_complete":identity(raw_complete),
        "files_authenticated":len(files), "ledger_records":26,
        "controller_outputs_fully_reconstructed":11,"actual_patch_transcripts_reconstructed":2,
        "accepted_local_state_and_handle_authenticated":True,
        "whole196_words_restored":True,"whole_canonical_restored":True,"whole_original_gzip_restored":True,
        "actual_original_gzip_bytes":len(original),"gzip_recompressed":False,
        "new_native_model_DP_solver_training_calls":0,
        "all_state_scientific_values_not_recomputed":True,
        "trust_original_scientific_executor_and_source_bound_gate_owner":True,
        "production_adoption":False}
