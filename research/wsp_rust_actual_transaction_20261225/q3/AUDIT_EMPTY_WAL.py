"""Read-only, standard-library audit of the actual 48-role transaction run.

This does not instantiate Hepta, load a native image or issue another invocation.
It independently checks retained bytes and receipts; it is not a model-quality
evaluation or an independent proof of the HIA compiler's semantics.
"""
import argparse
import hashlib
import json
import sqlite3
import struct
from pathlib import Path


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(canonical(value))


def pin(data):
    return {"bytes": len(data), "sha256": sha(data)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--protocol", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = args.run.resolve(strict=True)
    protocol = json.loads(args.protocol.read_bytes())
    original_desc = protocol["original_quality_protocol"]
    original_raw = Path(original_desc["path"]).read_bytes()
    assert pin(original_raw) == {k: original_desc[k] for k in ("bytes", "sha256")}
    original = json.loads(original_raw)
    inputs = {}
    for name, desc in original["input_files"].items():
        raw = Path(desc["path"]).read_bytes()
        assert pin(raw) == {k: desc[k] for k in ("bytes", "sha256")}
        inputs[name] = raw
    assert len(inputs) == 48
    input_pins = {name: pin(raw) for name, raw in inputs.items()}
    assert json.loads((root / "ACTUAL_INPUTS_BEFORE.json").read_bytes()) == input_pins
    assert json.loads((root / "ACTUAL_INPUTS_AFTER.json").read_bytes()) == input_pins
    actual_inputs = inputs
    dbpath = root / "service/state.sqlite3"
    before = pin(dbpath.read_bytes())
    # A closed read-only SQLite connection may retain an empty WAL/SHM pair.
    # Only absent or zero-byte WAL is admitted; nonempty WAL is never ignored.
    sidecars_before = {suffix: pin(dbpath.with_name(dbpath.name+suffix).read_bytes())
                       if dbpath.with_name(dbpath.name+suffix).exists() else None
                       for suffix in ("-wal", "-shm")}
    assert sidecars_before["-wal"] is None or sidecars_before["-wal"]["bytes"] == 0, "nonempty WAL requires a distinct audit protocol"
    db = sqlite3.connect(dbpath.as_uri() + "?mode=ro&immutable=1", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    rows = {r["id"]: dict(r) for r in db.execute("SELECT * FROM artifacts")}
    verified = {}
    for key, row in rows.items():
        raw = (root / "service/artifacts" / row["sha256"]).read_bytes()
        assert sha(raw) == row["sha256"]
        meta = json.loads(row["metadata"])
        assert digest({"sha256": row["sha256"], "kind": row["kind"], "metadata": meta}) == row["content_key"]
        verified[key] = (raw, meta)

    def artifact(ref, kind=None):
        row = rows[ref["id"]]
        assert ref == {k: row[k] for k in ("id", "sha256", "uri")}
        assert kind is None or row["kind"] == kind
        return verified[ref["id"]]

    records = {}
    route=json.loads((root / "RUST_ROUTE_RESULT.json").read_bytes())
    assert route["passed"] is True and route["Rust_MCP_socket_route_qualified"] is True
    native_root=Path(route["native_root"])
    assert native_root==Path(protocol["sessions_root"])/route["session_id"]/"artifacts/native"
    for path in native_root.glob("*.json"):
        value = json.loads(path.read_bytes())
        assert set(value) == {"payload", "sha256"} and digest(value["payload"]) == value["sha256"]
        records[path.name] = value["payload"]
    calls = [dict(r) for r in db.execute("SELECT * FROM hia_owned_lease_calls_v1 ORDER BY CAST(started_ns AS INTEGER)")]
    leases = [dict(r) for r in db.execute("SELECT * FROM hia_owned_leases_v1")]
    owners = [dict(r) for r in db.execute("SELECT * FROM hia_owned_lease_owners_v1")]
    assert len(calls) == 218 and len(leases) == 2 and len(owners) == 1
    assert owners[0]["state"] == "closed"
    owner = owners[0]["owner"]
    lease_map = {}
    for lease in leases:
        value, release = json.loads(lease["lease"]), json.loads(lease["release_result"])
        assert lease["state"] == "released" and lease["owner"] == owner
        assert value["generation"] == "1" and release == {"artifact_retained": True, "generation": "1", "released": True}
        assert int(lease["released_ns"]) >= int(lease["acquired_ns"])
        lease_map[lease["request_id"]] = value
    intent_keys = {n[len("call-"):-len(".intent.json")] for n in records if n.startswith("call-") and n.endswith(".intent.json")}
    done_keys = {n[len("call-"):-len(".done.json")] for n in records if n.startswith("call-") and n.endswith(".done.json")}
    assert len(intent_keys) == 218 and intent_keys == done_keys
    parent = (root / "SOURCE_ADAPTER.safetensors").read_bytes()
    stage = (root / "EXPECTED_STAGE.safetensors").read_bytes()
    assert parent == inputs["source_adapter"] == inputs["restored_adapter"]
    assert stage == inputs["stage_adapter"]
    assert len(parent) == len(stage) == 9988 and parent[:472] == stage[:472]
    patches, logits = [], []
    for index, row in enumerate(calls):
        assert row["state"] == "complete" and row["owner"] == owner
        assert int(row["completed_ns"]) >= int(row["started_ns"])
        key = row["request_id"].removeprefix("runtime/")
        intent, done = records["call-" + key + ".intent.json"], records["call-" + key + ".done.json"]
        assert digest(intent["request_id"]) == key and done["request_sha256"] == digest(intent)
        request, result = json.loads(row["request"]), json.loads(row["result"])
        lease = lease_map[row["acquire_request_id"]]
        assert done["result"] == result and request["lease"] == lease
        assert request["arguments"] == intent["params"]["arguments"]
        assert request["function"] == intent["params"]["function"]
        assert result["status"] == "returned" and result["termination_confirmed"] is True and result["values"] == [0]
        assert result["generation"] == lease["generation"] and result["artifact"] == lease["artifact"]
        inputs = [bytes.fromhex(a["bytes_hex"]) for a in request["arguments"]]
        outputs = []
        assert len(result["buffers"]) == 2
        for n, b in enumerate(result["buffers"]):
            raw, meta = artifact(b["artifact"], "invocation-buffer")
            assert b["argument"] == n and b["byte_length"] == len(raw) and b["sha256"] == sha(raw)
            assert b["kind"] == ("readbuf" if n == 0 else "mutbuf")
            assert meta == {"argument": n, "artifact": lease["artifact"], "function": request["function"],
                            "generation": lease["generation"], "lease": lease["id"], "termination_confirmed": True}
            outputs.append(raw)
        assert outputs[0] == inputs[0], "readbuf must remain byte-identical"
        if request["function"] == "patch_f32":
            assert index in (72, 145) and row["acquire_request_id"] == "acquire/patch"
            assert len(inputs[0]) == 36 and inputs[0][:4] == b"P321"
            nrecords, nwords = struct.unpack_from("<II", inputs[0], 4)
            assert (nrecords, nwords) == (2, 2379) and len(inputs[1]) == 9516
            expected = bytearray(inputs[1])
            changed = []
            for n in range(nrecords):
                word, old, new = struct.unpack_from("<III", inputs[0], 12 + 12 * n)
                assert struct.unpack_from("<I", expected, 4 * word)[0] == old
                struct.pack_into("<I", expected, 4 * word, new)
                changed.append(word)
            assert changed == [64, 65] and outputs[1] == bytes(expected)
            if index == 72:
                assert inputs[1] == parent[472:] and outputs[1] == stage[472:]
            else:
                assert inputs[1] == patches[0]["output"], "inverse must use the actual first patch output"
                assert parent[:472] + outputs[1] == parent
            patches.append({"input": inputs[1], "output": outputs[1], "result": result})
        else:
            assert request["function"] == "act2_b2_rne" and row["acquire_request_id"] == "acquire/quality"
            assert len(inputs[0]) == 20 and len(inputs[1]) == 8
            quality_index = len(logits)
            batch, position = divmod(quality_index, 72)
            original_inputs = actual_inputs
            model = stage if batch == 1 else parent
            expected_input = (original_inputs["BASE"][8*position:8*(position+1)]
                              + original_inputs["T"][4*position:4*(position+1)] + model[728:736])
            expected_logits = original_inputs["stage_actual_logits"] if batch == 1 else original_inputs["baseline_logits"]
            assert inputs[0] == expected_input and inputs[1] == b"\xa5" * 8
            assert outputs[1] == expected_logits[8*position:8*(position+1)]
            logits.append(outputs[1])
    assert len(patches) == 2 and len(logits) == 216
    transaction = json.loads((root / "TRANSACTION.json").read_bytes())
    for field, offset, expected in (("baseline_quality", 0, "ACCEPT"), ("stage_quality", 72, "REJECT"), ("inverse_quality", 144, "ACCEPT")):
        q = transaction[field]
        raw, _ = artifact(q["logits_artifact"], "runtime-act2-b-cache-logits")
        assert q["decision"] == expected and raw == b"".join(logits[offset:offset+72]) and pin(raw) == q["logits"]
    for field, expected in (("stage_transform", stage), ("inverse_transform", parent)):
        raw, meta = artifact(transaction[field]["artifact"], "runtime-act2-transaction-snapshot")
        assert raw == expected and meta == transaction[field]["metadata"]
    assert transaction["status"] == "ROLLED_BACK" and transaction["rollback_bytes_verified"] is True
    assert transaction["rollback_quality_verified"] is True and transaction["model_publication"] is False
    admissions = {"Core": 0, "native": 0}
    for role in ("patch", "quality"):
        admission = json.loads((root / (role + "_admission.json")).read_bytes())
        measurement = json.loads(artifact(admission["evaluation"]["measurements"], "measurements")[0])
        assert measurement["planned_workload_complete"] is True
        for side in ("baseline", "candidate"):
            native = measurement["native_runs"][side]["normal"]
            core = measurement["reference_runs"][side]
            assert native["termination_confirmed"] is True and core["termination_confirmed"] is True
            assert native["report"]["complete"] is True and core["report"]["complete"] is True
            assert native["report"]["warmup"] == core["report"]["warmup"] == 0
            assert native["report"]["measured_calls"] == native["report"]["completed_cases"] == core["report"]["completed_cases"] == 1
            admissions["native"] += native["report"]["measured_calls"]
            admissions["Core"] += core["report"]["completed_cases"]
    source = Path(protocol["hepta_source"])
    package = {}
    for path in sorted((source / "hepta").rglob("*")):
        assert not path.is_symlink() and path.suffix != ".pyc" and "__pycache__" not in path.parts
        if path.is_file():
            package[path.relative_to(source).as_posix()] = sha(path.read_bytes())
    assert digest(package) == original["hepta_package_sha256"]
    source_before = json.loads((root / "SOURCE_CLOSURE_BEFORE.json").read_bytes())
    assert source_before == json.loads((root / "SOURCE_CLOSURE_AFTER.json").read_bytes())
    assert source_before["hepta_package_sha256"] == digest(package)
    for filename, expected in source_before["support_files"].items():
        assert pin(Path(filename).read_bytes()) == expected
    mcp_calls=[]
    for epoch in ('controller1','controller2'):
        pending={}
        for line in (root/(epoch+'.jsonl')).read_bytes().splitlines():
            item=json.loads(line);value=item['value']
            if item['direction']=='request':
                if 'id' in value:pending[value['id']]=value
            else:
                if 'id' not in value:
                    assert 'method' in value;continue
                request=pending.pop(value['id'])
                if request['method']=='tools/call':
                    params=request['params'];returned=value.get('result',{})
                    parsed=None
                    if not returned.get('isError') and 'error' not in value:
                        text=[part['text'] for part in returned.get('content',[]) if part.get('type')=='text']
                        assert len(text)==1;parsed=json.loads(text[0])
                    mcp_calls.append({'epoch':epoch,'tool':params['name'],'arguments':params['arguments'],
                                      'isError':bool(returned.get('isError') or 'error' in value),'parsed':parsed})
        assert not pending
    opens=[x for x in mcp_calls if x['tool']=='weight_open'];assert len(opens)==1
    assert opens[0]['parsed']['session_id']==route['session_id'] and opens[0]['parsed']['job_id']==route['worker_job_id']
    analyzed=[x for x in mcp_calls if x['tool']=='weight_call']
    assert len(analyzed)==3 and [x['isError'] for x in analyzed]==[False,False,True]
    assert analyzed[0]['arguments']==analyzed[1]['arguments']
    assert analyzed[0]['parsed']['job_id']==analyzed[1]['parsed']['job_id']
    assert analyzed[0]['arguments']['request_id']=='actual-original'
    assert analyzed[2]['arguments']['request_id']=='actual-original'
    assert analyzed[2]['arguments']['params']['candidate_ref']['key']=='0'*64
    statuses=[x for x in mcp_calls if x['tool']=='weight_status' and not x['isError']]
    assert len(route['client_terminals'])==2
    for terminal in route['client_terminals']:
        observed=terminal['observation'];request_id=terminal['request_id']
        assert request_id in ('actual-original','close')
        assert observed['terminal_publication_confirmed'] is True and observed['output_complete'] is True and observed['output_durable'] is True
        assert observed['state']=='succeeded' and observed['exit_code']==0 and not observed.get('timed_out',False)
        assert any(x['arguments'].get('request_id')==request_id and x['parsed']==observed for x in statuses)
        if request_id=='actual-original':assert observed['job_id']==analyzed[0]['parsed']['job_id']
    worker=route['worker_terminal']
    assert worker['job_id']==route['worker_job_id'] and worker['state']=='succeeded' and worker['exit_code']==0
    assert worker['terminal_publication_confirmed'] is True and worker['output_complete'] is True and worker['output_durable'] is True
    assert any('request_id' not in x['arguments'] and x['parsed']==worker for x in statuses)
    assert route['close']['closed'] and route['close']['cleanup_confirmed'] and route['close']['worker_termination_confirmed']
    entry=Path(protocol['worker_entry']['path'])
    worker_files=[entry]+sorted((entry.parent/'weight_runtime').glob('*.py'))
    assert digest({x.relative_to(entry.parent).as_posix():sha(x.read_bytes()) for x in worker_files})==protocol['worker_package_identity']['package_sha256']
    assert pin(Path(protocol['runtime_binary']['path']).read_bytes())=={k:protocol['runtime_binary'][k] for k in ('bytes','sha256')}
    resources=route['worker_resource_readback']
    assert resources['cmdline'][:4]==['/usr/bin/python3','-I','-S',str(entry)] and resources['memory_max']==str(2*1024**3)
    quota,period=map(int,resources['cpu_max'].split());assert quota==period and resources['nice']==10
    db.close()
    assert pin(dbpath.read_bytes()) == before, "read-only audit changed database"
    sidecars_after = {suffix: pin(dbpath.with_name(dbpath.name+suffix).read_bytes())
                      if dbpath.with_name(dbpath.name+suffix).exists() else None
                      for suffix in ("-wal", "-shm")}
    assert sidecars_after == sidecars_before, "read-only audit changed database sidecars"
    result = {"schema": "hepta.weight.native-transaction-byte-audit.v1", "passed": True,
              "database_before_after": before, "database_sidecars_before_after": sidecars_before, "database_unchanged": True, "database_sidecars_unchanged": True, "new_native_invocations": 0,
              "artifact_rows_verified": len(rows), "lifecycle_records_verified": len(records),
              "owned_complete_calls": len(calls), "actual_patch_calls": len(patches), "actual_quality_calls": len(logits),
              "admission_calls": admissions, "total_native_calls": len(calls) + admissions["native"],
              "original_owner_closed": True, "leases_released": len(leases), "lease_generations": ["1", "1"],
              "all_actual_buffer_bytes_and_metadata_verified": True, "inverse_uses_actual_stage_payload": True,
              "full_adapter_restored_bytes": len(parent), "full_adapter_restored": True,
              "original_source_files_verified": len(package) + len(source_before["support_files"]),
              "hepta_package_sha256": digest(package), "runtime_controller_commit": protocol["runtime_commit"],
              "actual_input_roles_verified": len(actual_inputs),
              "synthetic_cache_admission_fixture": False, "actual_historical_checkpoint_slice_qualified": True,
              "Rust_MCP_route_qualified": True, "MCP_transcript_calls_verified": len(mcp_calls), "cold_controller_reused_original_client": True, "two_serialized_client_terminals_and_worker_terminal_verified": True, "rust_runtime_commit": protocol["rust_runtime_commit"], "scientific_quality_improvement_claimed": False,
              "audit_script": pin(Path(__file__).read_bytes())}
    args.output.write_bytes(json.dumps(result, sort_keys=True, indent=2).encode() + b"\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
