"""Read-only, standard-library audit of the synthetic native transaction run.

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
    parser.add_argument("--hepta-source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = args.run.resolve(strict=True)
    dbpath = root / "service/state.sqlite3"
    before = pin(dbpath.read_bytes())
    assert not dbpath.with_name(dbpath.name + "-wal").exists(), "closed snapshot required"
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
    for path in (root / "native").glob("*.json"):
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
    parent = (root / "SYNTHETIC_PARENT.safetensors").read_bytes()
    stage = (root / "SYNTHETIC_STAGE.safetensors").read_bytes()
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
            b0, b1, t, w0, w1 = struct.unpack("<5f", inputs[0])
            assert (b0, b1, t) == (1.0, 0.0, 1.0)
            assert (w0, w1) == ((0.0, 0.0) if 73 <= index <= 144 else (1.0, -1.0))
            # These exact integers have no rounding ambiguity; this check does
            # not claim a second general implementation of software RN-even.
            assert outputs[1] == struct.pack("<2f", b0 + t * w0, b1 + t * w1)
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
    source_identity = json.loads((args.hepta_source / "SOURCE_IDENTITY.json").read_bytes())
    assert source_identity["commit"] == "efc25976cddc127aca6ec763aea404a723adc7e1"
    for rel, expected in source_identity["files"].items():
        path = args.hepta_source / rel
        assert path.resolve().is_relative_to(args.hepta_source.resolve())
        assert pin(path.read_bytes()) == expected, rel
    db.close()
    assert pin(dbpath.read_bytes()) == before, "read-only audit changed database"
    result = {"schema": "hepta.weight.native-transaction-byte-audit.v1", "passed": True,
              "database_before_after": before, "database_unchanged": True, "new_native_invocations": 0,
              "artifact_rows_verified": len(rows), "lifecycle_records_verified": len(records),
              "owned_complete_calls": len(calls), "actual_patch_calls": len(patches), "actual_quality_calls": len(logits),
              "admission_calls": admissions, "total_native_calls": len(calls) + admissions["native"],
              "original_owner_closed": True, "leases_released": len(leases), "lease_generations": ["1", "1"],
              "all_actual_buffer_bytes_and_metadata_verified": True, "inverse_uses_actual_stage_payload": True,
              "full_adapter_restored_bytes": len(parent), "full_adapter_restored": True,
              "original_source_files_verified": len(source_identity["files"]), "source_commit": source_identity["commit"],
              "synthetic_cache_admission_fixture": True, "actual_checkpoint_qualified": False,
              "Rust_MCP_route_qualified": False, "scientific_quality_improvement_claimed": False,
              "audit_script": pin(Path(__file__).read_bytes())}
    args.output.write_bytes(json.dumps(result, sort_keys=True, indent=2).encode() + b"\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
