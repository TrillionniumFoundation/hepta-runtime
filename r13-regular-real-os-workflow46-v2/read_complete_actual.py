"""Pure data readback; never imports or executes archived code."""
from pathlib import Path
import ast, hashlib, json, re, time, zipfile

ROOT = Path(__file__).resolve().parent
FIELDS = {"st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns"}
OWNER_METHODS = ["__init__", "on_signal", "launch", "observe", "reap", "tick", "cleanup", "close"]

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read_zip(version, size, sha, count):
    raw = (ROOT / (version + "-original.zip")).read_bytes()
    assert len(raw) == size and hashlib.sha256(raw).hexdigest() == sha
    members = {}
    rows = []
    with zipfile.ZipFile(ROOT / (version + "-original.zip")) as archive:
        infos = archive.infolist()
        assert len(infos) == count and len({i.filename for i in infos}) == count
        for info in infos:
            assert not info.is_dir()
            assert not info.filename.startswith("/") and all(x not in ("", ".", "..") for x in info.filename.split("/"))
            data = archive.read(info)
            assert len(data) == info.file_size
            members[info.filename] = data
            rows.append({"name": info.filename, "crc32": info.CRC, **pin(data)})
    return members, {"zip": pin(raw), "members": rows, "decoded_bytes": sum(x["bytes"] for x in rows)}

def main():
    start = time.monotonic()
    request_raw = (ROOT / "REQUEST.json").read_bytes()
    request = json.loads(request_raw)
    bundle_raw = (ROOT / "input-bundle.json").read_bytes()
    assert pin(bundle_raw) == request["bundle"]
    bundle = json.loads(bundle_raw)
    before, old_inventory = read_zip("v1", 14440, "4678539e46c930da179a18e6b83230beed36008cb45dd0e352ec1e344ba19ebb", 7)
    after, new_inventory = read_zip("v2", 17413, "92c9403286dab2a8834b99a81b536bb325422b14fec5e6f39ef62b7d55651537", 13)
    report = json.loads(after["actual/report.json"])
    old_report = json.loads(before["actual/report.json"])
    manifest = json.loads(after["manifest.json"])
    assert manifest == request["manifest"]
    assert report["status"] == "PASS_ALL_46_ORIGINAL_WORKFLOW_SOURCE_CONTROLS"
    assert report["complete_original_source_cases"] == 46 and len(report["groups"]) == 4
    assert report["qualification_seconds"] == 300 and report["elapsed_seconds"] < 300
    assert report["each_group_seconds"] == 60 and report["cleanup_seconds"] == 3
    assert report["source20_repeated"] is False and report["native_or_rust_workload_executed"] is False
    assert report["original900_qualified"] is False and report["error"] is None
    assert report["parent_executable"] == report["child_executable"] == "/usr/bin/python3"
    assert report["parent_python"].startswith("3.14.4 ")
    assert report["parent_commit"] == "0749e0d0cfa4f18b9059df7c3c844741127339b3"
    assert after["run_workflow_controls.py"] == before["run_workflow_controls.py"]
    assert pin(after["run_workflow_controls.py"]) == request["controller"] == report["controller"]
    assert pin(after["manifest.json"]) == report["manifest"]
    assert after["actual/source-before.json"] == after["actual/source-after.json"]
    assert before["actual/source-before.json"] == before["actual/source-after.json"]
    stamps = json.loads(after["actual/source-before.json"])
    assert len(stamps) == 21 and set(stamps) == set(manifest["source"])
    for name, observed in stamps.items():
        source_raw = bundle["files"]["source/" + name].encode()
        assert observed["pin"] == manifest["source"][name] == pin(source_raw)
        stamp = observed["stamp"]
        assert set(stamp) == FIELDS and all(isinstance(v, str) and v.isdecimal() for v in stamp.values())
        assert int(stamp["st_mode"]) == 0o100644 and int(stamp["st_nlink"]) == 1
        assert int(stamp["st_size"]) == len(source_raw)
    owner_raw = bundle["files"]["source/.github/scripts/hia_native_prepare.py"].encode()
    assert pin(owner_raw) == report["original_owner"] == manifest["owner"]
    owner = next(n for n in ast.parse(owner_raw).body if isinstance(n, ast.ClassDef) and n.name == "Owner")
    assert [n.name for n in owner.body if isinstance(n, ast.FunctionDef)] == OWNER_METHODS == report["all_eight_original_owner_methods"]
    expected_names = ["current21", "collector12", "materializer8", "source_pair5"]
    assert [g["name"] for g in report["groups"]] == expected_names
    checked = []
    for group in report["groups"]:
        name = group["name"]
        path = manifest["groups"][name]["path"]
        source_raw = bundle["files"]["source/" + path].encode()
        ids = sorted(c.name + "." + n.name for c in ast.parse(source_raw).body
                     if isinstance(c, ast.ClassDef) for n in c.body
                     if isinstance(n, ast.FunctionDef) and n.name.startswith("test_"))
        count = manifest["groups"][name]["count"]
        assert len(ids) == len(set(ids)) == count == group["expected_count"]
        err = after["actual/" + name + ".stderr"]
        out = after["actual/" + name + ".stdout"]
        actual = re.findall(rb"^test_[A-Za-z0-9_]+ \(__main__\.([A-Za-z0-9_]+\.test_[A-Za-z0-9_]+)\) \.\.\. ok$", err, re.M)
        observed = sorted(x.decode() for x in actual)
        assert observed == ids == group["actual_test_ids"] == group["expected_ast_ids"]
        assert len(actual) == count and re.search(rb"\nRan " + str(count).encode() + rb" tests in [0-9.]+s\n\nOK\n\Z", err)
        assert pin(err) == group["stderr"] and pin(out) == group["stdout"]
        assert pin(source_raw) == group["source"] == manifest["groups"][name]["source"]
        assert group["returncode"] == 0 and group["error"] is None and group["all_test_ids_match"] is True
        assert group["status"] == "PASS_COMPLETE_ORIGINAL_SOURCE_GROUP"
        assert group["qualification_seconds"] == 60 and group["cleanup_seconds"] == 3 and group["elapsed_seconds"] < 60
        assert group["command"] == ["/usr/bin/python3", "-I", "-B", report["cwd"] + "/" + path, "-v"]
        cleanup = group["cleanup"]
        assert cleanup["complete"] is True and cleanup["observed_echild"] is True
        assert cleanup["remaining_children"] == cleanup["errors"] == [] and cleanup["elapsed_seconds"] < 3
        assert group["owned_process_group_absent"] is True and group["pid_starttime_ticks"] > 0
        events = group["owner_events"]
        assert events[0]["kind"] == "started" and events[0]["command"] == group["command"]
        assert events[-1]["kind"] == "reaped" and events[-1]["returncode"] == 0
        assert events[0]["pid"] == events[-1]["pid"] == group["pid"] and events[0]["at_ns"] < events[-1]["at_ns"]
        checked.append({"name": name, "ids": ids, "source": group["source"], "elapsed_seconds": group["elapsed_seconds"],
                        "pid": group["pid"], "start_ticks": group["pid_starttime_ticks"], "cleanup": cleanup})
    assert old_report["status"] == "HOLD" and len(old_report["groups"]) == 1
    assert old_report["groups"][0]["name"] == "current21" and old_report["groups"][0]["returncode"] == 1
    old_stderr = before["actual/current21.stderr"]
    assert b"Ran 21 tests" in old_stderr and b"FAILED (failures=1)" in old_stderr
    assert b"test_original_assertion_or_nested_source_change_is_refused" in old_stderr
    assert old_report["groups"][0]["source"] == report["groups"][0]["source"]
    assert old_report["complete_original_source_cases"] == 20
    result = {"schema": "hepta.runtime.regular-workflow46.independent-data-readback.v1", "status": "PASS_COMPLETE_ORIGINAL_DATA_READBACK",
              "request": pin(request_raw), "source_handoff": request["source_handoff"], "actual_report": pin(after["actual/report.json"]),
              "old_actual": {"status": "HOLD", "21_group": "20 PASS / 1 FAIL", "remaining25": "NOT_RUN", **old_inventory},
              "new_actual": {"status": report["status"], "original_cases": 46, "elapsed_seconds": report["elapsed_seconds"], **new_inventory},
              "groups": checked, "all21_fullsource_and_nine_stat_fields_equal": True,
              "owner_whole_pin": report["original_owner"], "original_eight_owner_methods": OWNER_METHODS,
              "parent_and_child_python": report["parent_python"], "parent_and_child_executable": "/usr/bin/python3",
              "source20_repeated": False, "native_or_rust_executed": False, "original900_qualification_transferred": False,
              "reader_elapsed_seconds": time.monotonic() - start}
    target = ROOT / "independent-readback.json"
    target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": result["status"], "report": pin(target.read_bytes()), "groups": [len(g["ids"]) for g in checked],
                      "actual_seconds": report["elapsed_seconds"], "reader_seconds": result["reader_elapsed_seconds"]}, sort_keys=True))

if __name__ == "__main__":
    main()
