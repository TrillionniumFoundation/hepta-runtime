"""Read-only admission of the known failed q1's completed private native slot.

No HIA service, owner, compiler, subprocess or native invocation is created.
The original database preimage and all prior receipts must match the freeze.
"""
import hashlib
import json
from pathlib import Path
import sqlite3


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def fixed(desc):
    path = Path(desc["path"])
    assert path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
    before = path.stat()
    assert before.st_nlink == 1
    raw = path.read_bytes()
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert pin(raw) == {k: desc[k] for k in ("bytes", "sha256")}, str(path)
    return raw


def admit(protocol):
    p = protocol["prior_admission"]
    assert p["original_job"] == "1a2b27f605d-d253-2f9df"
    prior_protocol = json.loads(fixed(p["protocol"]))
    assert prior_protocol["process_key"] == "wsp-20261226-e044-p641-rust-v1"
    assert prior_protocol["owner"] == protocol["owner"] and prior_protocol["slot"] == protocol["slot"]
    terminal = json.loads(fixed(p["terminal"]))
    assert terminal["job_id"] == p["original_job"] and terminal["state"] == "failed" and terminal["exit_code"] == 1
    assert all(terminal[key] is True for key in ("output_complete", "output_durable", "terminal_publication_confirmed"))
    assert terminal["timed_out"] is False and terminal["cancelled"] is False
    observed = json.loads(fixed(p["readonly_result"]))
    assert observed["passed"] is True and observed["original_job"] == p["original_job"]
    assert observed["database_and_sidecars_unchanged"] is True
    assert observed["admission_calls"] == {"Core": 2, "native": 2}
    assert all(value == 0 for value in observed["owned_rows"].values()) and observed["active_native_leases"] == 0
    assert not any(observed["paths_present"].values())
    raw_files = {name: fixed(desc) for name, desc in p["frozen_files"].items()}
    files = {name: json.loads(raw) for name, raw in raw_files.items() if name.endswith(".json")}
    failure, route = files["RESULT.json"], files["RUST_ROUTE_RESULT.json"]
    assert failure["passed"] is False and failure["error_type"] == "NameError" and failure["error"] == "name 'OWNERS' is not defined"
    assert route["failure"]["type"] == "NameError" and "session_id" not in route and "unfinished_original_operation" not in route
    old_output = Path(prior_protocol["output"])
    for path in (Path(prior_protocol["sessions_root"]), old_output / "controller", old_output / "jobs",
                 old_output / "worker_tmp", old_output / "OPEN_REQUEST.private.json", old_output / "DISPATCH_INTENT.json"):
        assert not path.exists(), "previously absent q1 effect path appeared: " + str(path)
    service = Path(p["service_root"])
    assert service == old_output / "service" and str(service) == protocol["reused_service_root"]
    database = service / "state.sqlite3"
    before = {suffix: pin(database.with_name(database.name + suffix).read_bytes())
              if database.with_name(database.name + suffix).exists() else None for suffix in ("", "-wal", "-shm")}
    assert before == observed["database_pins"] == p["database_preimage"]
    assert before["-wal"] is None or before["-wal"]["bytes"] == 0
    dbraw = fixed({"path": str(database), **before[""]})
    db = sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA query_only=ON")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for name in ("hia_owned_lease_owners_v1", "hia_owned_leases_v1", "hia_owned_lease_calls_v1"):
            assert name not in tables or db.execute("SELECT COUNT(*) FROM " + name).fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM leases WHERE active=1").fetchone()[0] == 0
        assert all(row[0] == "completed" for row in db.execute("SELECT state FROM requests"))
        assert [dict(row) for row in db.execute("SELECT * FROM slots")] == observed["private_slots"]
        def artifact(ref, kind=None):
            row = db.execute("SELECT * FROM artifacts WHERE id=?", (ref["id"],)).fetchone()
            assert row is not None and ref == {key: row[key] for key in ("id", "sha256", "uri")}
            assert kind is None or row["kind"] == kind
            metadata = json.loads(row["metadata"])
            assert digest({"sha256": row["sha256"], "kind": row["kind"], "metadata": metadata}) == row["content_key"]
            path = service / "artifacts" / row["sha256"]
            data = fixed({"path": str(path), "bytes": path.stat().st_size, "sha256": row["sha256"]})
            return data, metadata
        word, build = files["WORD_PROFILE.json"], files["BUILD.json"]
        admission, adoption = files["ADMISSION.json"], files["PRIVATE_SLOT_ADOPTION.json"]
        assert word["owner"] == protocol["owner"] and word["target_slot"] == protocol["slot"] and word["generation"] == "1"
        assert word["native_artifact"] == build["build"]["native_artifact"] == adoption["active_artifact"]
        assert adoption["current"] == {"epoch": "1", "generation": "1"} and adoption["target_slot"] == protocol["slot"]
        image, metadata = artifact(word["native_artifact"], "native")
        assert pin(image) == word["native_image"] == build["actual_image"] == protocol["expected_native_image"]
        assert metadata == build["metadata"] and digest(metadata) == word["native_metadata_sha256"]
        assert metadata["installation"] == word["service_identity"] == p["service_identity"]
        assert metadata["signatures"] == {"patch_head147_f64": {
            "abi": "hepta.hia.agent.borrowed-byte-snapshots.v1", "params": ["readbuf", "mutbuf"],
            "returns": ["u32"], "max_buffer_bytes": 65536}}
        evaluation = admission["evaluation"]
        assert evaluation["outcome"] == "unchanged" and evaluation["planned_workload_complete"] is True
        assert evaluation["termination_confirmed"] is True
        measured = json.loads(artifact(evaluation["measurements"], "measurements")[0])
        counts = {"Core": 0, "native": 0}
        for side in ("baseline", "candidate"):
            for kind, entry in (("Core", measured["reference_runs"][side]), ("native", measured["native_runs"][side]["normal"])):
                assert entry["termination_confirmed"] is True and entry["report"]["complete"] is True
                assert entry["report"]["completed_cases"] == 1 and entry["report"]["warmup"] == 0
                if kind == "native": assert entry["report"]["measured_calls"] == 1
                counts[kind] += 1
        assert counts == files["ADMISSION_COUNTS.json"] == {"Core": 2, "native": 2}
        for ref in (evaluation["evaluation_receipt"], admission["core"]["verification_receipt"],
                    admission["encoding"]["verification_receipt"], adoption["adoption_receipt"]):
            artifact(ref)
    finally:
        db.close()
    assert fixed({"path": str(database), **before[""]}) == dbraw
    after = {suffix: pin(database.with_name(database.name + suffix).read_bytes())
             if database.with_name(database.name + suffix).exists() else None for suffix in ("", "-wal", "-shm")}
    assert before == after
    return {"passed": True, "prior_job": p["original_job"], "prior_admission_calls": counts,
        "native_artifact": word["native_artifact"], "native_image": pin(image),
        "native_metadata_sha256": digest(metadata), "service_identity": word["service_identity"],
        "target_slot": protocol["slot"], "generation": "1", "database_preimage": before,
        "new_Core_calls": 0, "new_admission_native_calls": 0, "new_owners": 0}, dbraw
