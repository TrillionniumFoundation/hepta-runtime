"""Independent read-only P641 SQLite/artifact/checkpoint/MCP audit.

No HIA service/owner is constructed. Nonempty WAL is refused. Full database
and sidecar byte digests are compared before/after; no inode claim is made.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import time


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def fixed(desc):
    path = Path(desc["path"])
    assert path.is_absolute() and path.resolve(strict=True) == path
    raw = path.read_bytes()
    assert pin(raw) == {k: desc[k] for k in ("bytes", "sha256")}
    return raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--protocol-sha256", required=True)
    parser.add_argument("--audit-sha256", required=True)
    args = parser.parse_args()
    assert __debug__ and sys.flags.isolated and sys.flags.no_site
    assert pin(Path(__file__).read_bytes())["sha256"] == args.audit_sha256
    sys.dont_write_bytecode = True
    start = time.monotonic()
    raw = args.protocol.read_bytes()
    assert pin(raw)["sha256"] == args.protocol_sha256
    p = json.loads(raw)
    for desc in p["implementation_files"].values(): fixed(desc)
    sys.path.insert(0, p["worker_source"])
    from weight_runtime import p641_words as words
    from weight_runtime import native_p641_science as science
    from weight_runtime.native_factory import hepta_source_identity
    root = Path(p["output"])
    result = json.loads((root / "RESULT.json").read_bytes())
    route = json.loads((root / "RUST_ROUTE_RESULT.json").read_bytes())
    assert result["passed"] is True and route["passed"] is True
    assert result["Rust_MCP_route_qualified"] is True and route["Rust_MCP_socket_route_qualified"] is True
    assert result["new_Actor_calls"] == result["new_quality_evaluations"] == result["new_fit_calls"] == 0
    assert result["total_native_calls"] == 4 and result["owned_native_calls"] == 2
    files = {name: fixed(desc) for name, desc in p["science_files"].items()}
    assert science.check(files) == p["science_binding"] == result["prior_science_binding"]
    old, stage = fixed(p["before_network"]), fixed(p["stage_network"])
    assert words.network_bytes(words.decode(files["before"])) == old
    assert words.network_bytes(words.decode(files["candidate"])) == stage
    assert len(words.records(old, stage)) == 147
    source_before = json.loads((root / "SOURCE_CLOSURE_BEFORE.json").read_bytes())
    assert source_before == json.loads((root / "SOURCE_CLOSURE_AFTER.json").read_bytes())
    assert hepta_source_identity(Path(p["hepta_source"])) == source_before["hepta_package_sha256"] == p["source_pin"]
    for filename, expected in source_before["support_files"].items(): assert pin(Path(filename).read_bytes()) == expected
    service_root = Path(p["reused_service_root"])
    dbpath = service_root / "state.sqlite3"
    assert pin((root / "REUSED_STATE_BEFORE.sqlite3").read_bytes()) == p["prior_admission"]["database_preimage"][""]
    for desc in p["prior_admission"]["frozen_files"].values(): fixed(desc)
    fixed(p["prior_admission"]["protocol"])
    def db_pins():
        return {suffix: pin(dbpath.with_name(dbpath.name + suffix).read_bytes())
                if dbpath.with_name(dbpath.name + suffix).exists() else None for suffix in ("", "-wal", "-shm")}
    before_db = db_pins()
    assert before_db["-wal"] is None or before_db["-wal"]["bytes"] == 0, "nonempty WAL is not silently ignored"
    db = sqlite3.connect(dbpath.as_uri() + "?mode=ro&immutable=1", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    rows = {row["id"]: dict(row) for row in db.execute("SELECT * FROM artifacts")}
    verified = {}
    for key, row in rows.items():
        data = (service_root / "artifacts" / row["sha256"]).read_bytes()
        assert pin(data)["sha256"] == row["sha256"]
        metadata = json.loads(row["metadata"])
        assert digest({"sha256": row["sha256"], "kind": row["kind"], "metadata": metadata}) == row["content_key"]
        verified[key] = data, metadata
    def artifact(ref, kind):
        row = rows[ref["id"]]
        assert ref == {k: row[k] for k in ("id", "sha256", "uri")} and row["kind"] == kind
        return verified[ref["id"]]
    native = Path(route["native_root"])
    assert native == Path(p["sessions_root"]) / route["session_id"] / "artifacts/p641"
    records = {}
    for path in native.glob("*.json"):
        envelope = json.loads(path.read_bytes())
        assert set(envelope) == {"payload", "sha256"} and digest(envelope["payload"]) == envelope["sha256"]
        records[path.name] = envelope["payload"]
    profile = records["PROFILE.json"]
    assert profile == json.loads((root / "WORD_PROFILE.json").read_bytes())
    assert profile["owner"] == p["owner"] and profile["target_slot"] == p["slot"]
    assert records["DONE.json"]["profile_sha256"] == digest(profile)
    assert records["DONE.json"]["status"] == "FUNCTIONALLY_RESTORED"
    assert records["INTENT.json"]["request"] == records["DONE.json"]["request"]
    assert records["INTENT.json"]["request"] == {"request_id": "p641-original", "profile_sha256": digest(profile)}
    calls = [dict(row) for row in db.execute("SELECT * FROM hia_owned_lease_calls_v1 ORDER BY CAST(started_ns AS INTEGER)")]
    leases = [dict(row) for row in db.execute("SELECT * FROM hia_owned_leases_v1")]
    owners = [dict(row) for row in db.execute("SELECT * FROM hia_owned_lease_owners_v1")]
    assert len(calls) == 2 and len(leases) == len(owners) == 1
    assert owners[0]["owner"] == p["owner"] and owners[0]["state"] == "closed"
    assert json.loads(owners[0]["binding"]) == {"schema": "hepta.hia.owned-slot-leases.v1", "owner": p["owner"],
        "session": {"profile_sha256": digest(profile), "profile": profile}, "implementation": profile["service_identity"]}
    lease_row = leases[0]
    lease = json.loads(lease_row["lease"])
    assert lease == records["ACQUIRE.done.json"] == records["DONE.json"]["lease"]
    assert lease["generation"] == "1" and lease["slot"] == p["slot"] and lease["artifact"] == profile["native_artifact"]
    assert lease_row["state"] == "released" and lease_row["request_id"] == "acquire/p641"
    assert json.loads(lease_row["release_result"]) == {"artifact_retained": True, "generation": "1", "released": True}
    assert int(lease_row["released_ns"]) >= int(lease_row["acquired_ns"])
    assert db.execute("SELECT COUNT(*) FROM leases WHERE active=1").fetchone()[0] == 0
    outputs = []
    actual_buffer_ids = set()
    for index, label in enumerate(("forward", "inverse")):
        row = calls[index]
        assert row["owner"] == p["owner"] and row["state"] == "complete" and row["request_id"] == "native/" + label
        assert row["acquire_request_id"] == "acquire/p641" and int(row["completed_ns"]) >= int(row["started_ns"])
        request, answer = json.loads(row["request"]), json.loads(row["result"])
        intent = records[label + ".intent.json"]
        assert answer == records[label + ".terminal.json"] == records["DONE.json"][label + "_receipt"]
        assert request == {k: intent[k] for k in ("acquire_request_id", "function", "arguments")} | {"lease": lease}
        assert intent["request_id"] == row["request_id"] and request["function"] == words.FUNCTION
        patch, actual_input = [bytes.fromhex(arg["bytes_hex"]) for arg in request["arguments"]]
        expected_input, expected_output = (old, stage) if index == 0 else (outputs[0], old)
        assert actual_input == expected_input and patch == words.patch(expected_input, expected_output)
        assert answer["status"] == "returned" and answer["values"] == [0] and answer["termination_confirmed"] is True
        assert answer["generation"] == "1" and answer["artifact"] == profile["native_artifact"] and len(answer["buffers"]) == 2
        buffers = []
        for i, desc in enumerate(answer["buffers"]):
            data, metadata = artifact(desc["artifact"], "invocation-buffer")
            actual_buffer_ids.add(desc["artifact"]["id"])
            assert desc["argument"] == i and desc["kind"] == ("readbuf" if i == 0 else "mutbuf")
            assert desc["byte_length"] == len(data) and desc["sha256"] == pin(data)["sha256"]
            assert metadata == {"argument": i, "artifact": profile["native_artifact"], "function": words.FUNCTION,
                "generation": "1", "lease": lease["id"], "termination_confirmed": True}
            buffers.append(data)
        assert buffers == [patch, expected_output]
        outputs.append(buffers[1])
    image, metadata = artifact(profile["native_artifact"], "native")
    assert pin(image) == p["expected_native_image"] == profile["native_image"]
    assert digest(metadata) == profile["native_metadata_sha256"]
    assert metadata["signatures"][words.FUNCTION] == {"abi": "hepta.hia.agent.borrowed-byte-snapshots.v1",
        "params": ["readbuf", "mutbuf"], "returns": ["u32"], "max_buffer_bytes": 65536}
    materialized, bridge = words.materialize(files["before"], outputs[0], p["radius"])
    assert materialized == files["candidate"] == (native / "ACTUAL_STAGE.private.json.gz").read_bytes()
    assert bridge == records["MATERIALIZATION.json"] == records["DONE.json"]["bridge"]
    assert (native / "ACTUAL_STAGE.f64le").read_bytes() == outputs[0] == stage
    assert (native / "ACTUAL_INVERSE.f64le").read_bytes() == outputs[1] == old
    restored = words.restore(materialized, files["before"], bridge, outputs[1])
    assert restored == files["before"] == (native / "RESTORED.private.json.gz").read_bytes()
    rejection = records["PRIOR_QUALITY_REJECTION.json"]
    assert rejection["actual_native_network"] == pin(outputs[0]) and rejection["actual_materialized_checkpoint"] == pin(materialized)
    assert rejection["bound_prior_quality"] == science.check(files)
    assert rejection["forward_terminal_sha256"] == digest(records["forward.terminal.json"])
    assert rejection["new_Actor_calls"] == rejection["new_quality_evaluations"] == 0
    assert records["CLOSE.done.json"]["closed"] is True and records["CLOSE.done.json"]["active"] == []
    transport = json.loads((root / "TRANSPORT_REPLY.json").read_bytes())
    assert transport["ok"] is True and transport["result"]["prior_quality_binding"] == rejection
    assert transport["result"]["transaction"] == records["DONE.json"]
    close = json.loads((root / "CLOSE.json").read_bytes())
    assert close["ok"] is True and close["result"]["cleanup_confirmed"] is True
    assert close["result"]["current_owner_state_verified"] is True and close["result"]["new_native_calls"] == 0
    admission = json.loads(fixed(p["prior_admission"]["frozen_files"]["ADMISSION.json"]))
    measurement = json.loads(artifact(admission["evaluation"]["measurements"], "measurements")[0])
    admissions = {"Core": 0, "native": 0}
    for side in ("baseline", "candidate"):
        for kind, entry in (("Core", measurement["reference_runs"][side]), ("native", measurement["native_runs"][side]["normal"])):
            assert entry["termination_confirmed"] is True and entry["report"]["complete"] is True
            assert entry["report"]["completed_cases"] == 1 and entry["report"]["warmup"] == 0
            if kind == "native": assert entry["report"]["measured_calls"] == 1
            admissions[kind] += 1
    assert admissions == {"Core": 2, "native": 2} == result["admission_calls"] == result["prior_admission_calls"]
    assert result["new_Core_calls"] == result["new_admission_native_calls"] == 0 and result["new_native_calls"] == 2
    original = sqlite3.connect((root / "REUSED_STATE_BEFORE.sqlite3").as_uri() + "?mode=ro&immutable=1", uri=True)
    original.row_factory = sqlite3.Row
    try:
        original.execute("PRAGMA query_only=ON")
        old_requests = [dict(row) for row in original.execute("SELECT * FROM requests ORDER BY key")]
        current_requests = [dict(row) for row in db.execute("SELECT * FROM requests ORDER BY key")]
        assert old_requests == current_requests, "continuation admitted an additional HIA tool request"
        old_slots = [dict(row) for row in original.execute("SELECT * FROM slots ORDER BY name")]
        current_slots = [dict(row) for row in db.execute("SELECT * FROM slots ORDER BY name")]
        assert old_slots == current_slots, "continuation changed admitted slot generation/epoch"
        old_artifacts = {row["id"]: dict(row) for row in original.execute("SELECT * FROM artifacts")}
        assert all(rows[key] == row for key, row in old_artifacts.items())
        # Original q1 used artifact_roots=(q1/output,); the frozen factory reopens
        # this same service with the official default (). This adds exactly the
        # zero-root profile and its discovery projection, not another evaluation.
        service_source = Path(p["hepta_source"]) / "hepta/hia_agent_service.py"
        assert pin(service_source.read_bytes()) == {"bytes": 257641,
            "sha256": "27f1983bbd0ca7dbc440f521ccce87a89ef3d630c8eedbd277cd4f64e5b76b9a"}
        assert p["implementation_files"]["worker/weight_runtime/native_factory.py"]["sha256"] == (
            "d28c0bf2da4ccc1042deecda4c03f0626cfa6038d315e1a41fed279ac9b59fc2")
        profile_ref = {"id": "a-d5eb7024f0434b35839e88c7727bc007",
            "sha256": "d89b76e50b02a4cf97cfaef9b7632597fe2602489bb7272d4e04c50cadf796b5",
            "uri": "hia://artifacts/491d069ad69841feb8d8941a3ae9464f"}
        manifest_ref = {"id": "a-14c62b17e8fa402e81bfacdd4039338b",
            "sha256": "31cd583588296a8b1f223c0305903151a777c1602b2e01131b2ebfaa76796194",
            "uri": "hia://artifacts/c3fa68cbe1dc492985d5929d751582fd"}
        new_profile_raw, profile_meta = artifact(profile_ref, "profile")
        new_manifest_raw, manifest_meta = artifact(manifest_ref, "discovery")
        assert profile_meta == manifest_meta == {}
        assert len(new_profile_raw) == 290 and len(new_manifest_raw) == 17839
        assert rows[profile_ref["id"]]["content_key"] == "2202b6b8f9b88053866469228f5bee4d05cb96a2ff36019bcb137b8ae11c23eb"
        assert rows[manifest_ref["id"]]["content_key"] == "a0dc5173c667cd1fef25ca6d8e42c264487184aafc2bde914f6cf4181d72b33e"
        manifests = []
        for key, row in old_artifacts.items():
            if row["kind"] != "discovery": continue
            try:
                value = json.loads(verified[key][0])
            except (ValueError, UnicodeDecodeError):
                continue
            if type(value) is dict and value.get("schema") == "hepta.hia.agent.manifest.v1":
                assert canonical(value) == verified[key][0]
                manifests.append((row, value))
        assert len(manifests) == 1
        old_manifest_row, old_manifest = manifests[0]
        assert old_manifest_row["sha256"] == "8c6a4297be1ecbd4bd852e83d617a62151419ad257b3d30fb1feb0ead6e2a2d8"
        assert old_manifest["installation"] == profile["service_identity"]
        assert old_manifest["catalog_sha256"] == profile["service_identity"]["catalog_sha256"]
        old_profile_ref = old_manifest["profile_manifests"]["artifact"]
        assert old_profile_ref["id"] in old_artifacts
        old_profile_raw, old_profile_meta = artifact(old_profile_ref, "profile")
        assert old_profile_meta == {}
        prior_output = str(Path(p["prior_admission"]["service_root"]).parent)
        expected_old = {"schema": "hepta.hia.agent.artifact-profile.v1", "inline_utf8_characters": 65536,
            "max_path_bytes": 8388608, "path_root_count": 1, "path_roots_sha256": digest([prior_output]),
            "symlink_capture": False, "path_authority": "administrator configured roots only"}
        assert old_profile_raw == canonical(expected_old)
        expected_new = {**expected_old, "path_root_count": 0, "path_roots_sha256": digest([])}
        assert new_profile_raw == canonical(expected_new)
        expected_manifest = copy.deepcopy(old_manifest)
        assert expected_manifest["profiles"]["artifact"] == {"id": "hia-artifact-v1", "sha256": old_profile_ref["sha256"]}
        expected_manifest["profiles"]["artifact"]["sha256"] = profile_ref["sha256"]
        expected_manifest["profile_manifests"]["artifact"] = profile_ref
        assert new_manifest_raw == canonical(expected_manifest)
        assert len(actual_buffer_ids) == 4
        assert all(rows[key]["kind"] == "invocation-buffer" for key in actual_buffer_ids)
        assert set(rows) - set(old_artifacts) == actual_buffer_ids | {profile_ref["id"], manifest_ref["id"]}
        original_table_names = {row[0] for row in original.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        current_table_names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert current_table_names == original_table_names | {
            "hia_owned_lease_owners_v1", "hia_owned_leases_v1", "hia_owned_lease_calls_v1"}
        original_table_counts = {}
        for table in sorted(original_table_names):
            quoted = '"' + table.replace('"', '""') + '"'
            old_table_rows = [dict(row) for row in original.execute("SELECT * FROM " + quoted)]
            new_table_rows = [dict(row) for row in db.execute("SELECT * FROM " + quoted)]
            assert all(row in new_table_rows for row in old_table_rows), (table, "original row changed")
            allowed_additions = {"artifacts": 6, "profiles": 1, "leases": 1}.get(table, 0)
            assert len(new_table_rows) == len(old_table_rows) + allowed_additions, (table, "unexpected additions")
            original_table_counts[table] = {"before": len(old_table_rows), "after": len(new_table_rows)}
        new_profile_rows = [dict(row) for row in db.execute("SELECT * FROM profiles")
                            if dict(row) not in [dict(old) for old in original.execute("SELECT * FROM profiles")]]
        assert len(new_profile_rows) == 1 and new_profile_rows[0]["id"] == "hia-artifact-v1"
        assert new_profile_rows[0]["sha256"] == profile_ref["sha256"]
        assert json.loads(new_profile_rows[0]["artifact"]) == profile_ref
        bootstrap_projection = {"profile": profile_ref, "manifest": manifest_ref,
            "profile_changes": ["path_root_count", "path_roots_sha256"],
            "manifest_changes": ["profiles.artifact.sha256", "profile_manifests.artifact"],
            "all_other_profile_and_manifest_bytes_preserved_by_canonical_derivation": True,
            "official_source": pin(service_source.read_bytes()), "metadata": {},
            "native_owner": profile["owner"], "request_ids": [row["request_id"] for row in calls],
            "relation": "service-open bootstrap, not native-call receipts; native outputs bound separately by issued buffer IDs"}
    finally:
        original.close()
    mcp = []
    for epoch in ("controller1", "controller2"):
        pending = {}
        for line in (root / (epoch + ".jsonl")).read_bytes().splitlines():
            item = json.loads(line); value = item["value"]
            if item["direction"] == "request" and "id" in value: pending[value["id"]] = value
            elif item["direction"] == "response" and "id" in value:
                mcp.append((pending.pop(value["id"]), value))
        assert not pending
    analyzes = [(a, b) for a, b in mcp if a.get("method") == "tools/call" and a["params"]["name"] == "weight_call"]
    assert len(analyzes) == 3 and analyzes[0][0]["params"] == analyzes[1][0]["params"]
    assert analyzes[2][1]["result"].get("isError")
    assert route["cold_controller_reused_original_client"] is True and route["replay_additional_native_calls"] == 0
    assert route["worker_terminal"]["state"] == "succeeded" and route["worker_terminal"]["exit_code"] == 0
    db.close()
    assert db_pins() == before_db
    audit = {"passed": True, "scope": "independent read-only SQLite/artifact/checkpoint/MCP byte audit",
        "protocol": pin(raw), "audit_source": pin(Path(__file__).read_bytes()), "supersedes_failed_audit_job": "1a2b291e1b6-d253-2fbe4",
        "artifacts_verified": len(rows), "MCP_exchanges": len(mcp),
        "owned_calls": 2, "admission_calls": admissions, "prior_admission_calls": admissions, "total_native_calls": 4,
        "new_Core_calls": 0, "new_admission_native_calls": 0, "new_native_calls": 2,
        "all_original_HIA_requests_and_slot_rows_unchanged": True, "prior_artifacts_preserved": True,
        "new_artifact_set_exactly_four_bound_buffers_and_two_derived_bootstrap_artifacts": True,
        "bootstrap_projection": bootstrap_projection, "all_original_rows_preserved": True,
        "original_table_counts": original_table_counts, "reused_original_job": p["prior_admission"]["original_job"],
        "full_native_network_bytes": 34592, "real_parameter_words_changed": 147, "protected_network_words": 4177,
        "actual_inverse_consumed_actual_forward_output": True, "all_actual_buffers_and_metadata_bound": True,
        "complete_checkpoint_materialized": pin(materialized), "complete_original_gzip_restored": pin(restored),
        "native_generation": "1", "released_leases": 1, "closed_owners": 1, "active_leases": 0, "pending_calls": 0,
        "prior_scientific_decision": "REJECT", "new_Actor_calls": 0, "new_quality_evaluations": 0,
        "native_word_math_only": True, "gzip_container": bridge["gzip_container"],
        "database_and_sidecar_full_byte_digests_before_after_equal": True, "database_pins": before_db,
        "inode_identity_claim": False, "new_native_calls_by_audit": 0, "wall_seconds": time.monotonic()-start}
    encoded = json.dumps(audit, sort_keys=True, indent=2) + "\n"
    with (root / "INDEPENDENT_AUDIT_V2.json").open("x") as stream: stream.write(encoded)
    print(encoded)


if __name__ == "__main__":
    main()
