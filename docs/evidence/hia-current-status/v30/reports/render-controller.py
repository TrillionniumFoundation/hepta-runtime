"""Render a pinned evidence ledger with the unchanged status renderer; no product execution."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback

ROOT = Path("/home/alex/HeptaRuntimeTasks/hia-current-status-v30-render-a0c846c577cc-v1")
OWNER = Path("/home/alex/HeptaRuntimeTasks/hia-d30-cold-private-dictionary-source-a0c846c577cc-v1/reference/tools/hia_selfhost_process_owner.py")

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns]

def read(path):
    assert path.resolve(strict=True) == path
    first = path.lstat()
    assert stat.S_ISREG(first.st_mode) and first.st_nlink == 1
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        assert stamp(os.fstat(descriptor)) == stamp(first)
        raw = bytearray()
        while part := os.read(descriptor, 1 << 20):
            raw.extend(part)
        assert len(raw) == first.st_size
        assert stamp(os.fstat(descriptor)) == stamp(first) == stamp(path.lstat())
        return bytes(raw), stamp(first)
    finally:
        os.close(descriptor)

def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    with path.open("xb") as stream:
        assert stream.write(raw) == len(raw)
        stream.flush()
        os.fsync(stream.fileno())
    assert read(path)[0] == raw
    return pin(raw)

def main(payload):
    assert sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode
    assert ROOT.resolve(strict=True) == ROOT
    output = ROOT / "evidence"
    output.mkdir(mode=0o700, exist_ok=False)
    report = {"schema": "hepta.current-status.original-renderer-run.v30",
              "status": "HOLD", "product_source_modified": False,
              "product_gate_executed": False, "native_execution": False,
              "runtime_image_activated": False, "children": [],
              "started_ns": time.monotonic_ns()}
    failure = None
    try:
        report["controller"] = pin(read(ROOT / "controller.py")[0])
        assert report["controller"]["git_blob"] == payload["controller_git_blob"]
        owner_raw, owner_stamp = read(OWNER)
        assert pin(owner_raw)["git_blob"] == "6f600ab75894859b9840c0311cc8891a67b6c53a"
        spec = importlib.util.spec_from_file_location("hia_status_data_owner_v30", OWNER)
        owner = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = owner
        spec.loader.exec_module(owner)
        assert read(OWNER) == (owner_raw, owner_stamp)
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LANG", "LC_ALL", "XDG_CONFIG_HOME", "GH_CONFIG_DIR")
               if name in os.environ}
        assert env.get("HOME") == os.environ.get("HOME")
        report["environment_keys"] = sorted(env)
        report["HOME_inherited_unchanged"] = True
        def run(label, argv):
            start = time.monotonic_ns()
            result = owner.run_owned(argv, cwd=str(ROOT), env=env,
                stdout_path=output / (label + ".stdout"), stderr_path=output / (label + ".stderr"),
                receipt_path=output / (label + ".owner.json"), qualification_seconds=60, cleanup_seconds=3)
            row = {"label": label, "argv": argv, "owner": result,
                   "elapsed_ns": time.monotonic_ns() - start,
                   "stdout": pin(read(output / (label + ".stdout"))[0]),
                   "stderr": pin(read(output / (label + ".stderr"))[0])}
            report["children"].append(row)
            assert result["status"] == "OWNED_PROCESS_COMPLETED" and result["returncode"] == 0
            assert result["supervisor_returncode"] == 0 and not result["timed_out"]
            cleanup = result["cleanup"]
            assert cleanup["complete"] and cleanup["leader_reaped"] and cleanup["observed_echild"]
            assert cleanup["remaining_direct_children"] == [] and cleanup["errors"] == []
            assert not cleanup["deadline_exceeded"] and cleanup["elapsed_ns"] <= 3000000000
            return read(output / (label + ".stdout"))[0]
        admitted = {}
        for role in ("renderer", "input"):
            expected = payload[role]
            raw_json = run("fetch-" + role, ["/usr/bin/gh", "api",
                "repos/TrillionniumFoundation/hepta-runtime/git/blobs/" + expected["git_blob"]])
            response = json.loads(raw_json)
            assert response["encoding"] == "base64"
            assert response["sha"] == expected["git_blob"] and response["size"] == expected["bytes"]
            raw = base64.b64decode(response["content"].replace("\n", ""), validate=True)
            assert pin(raw) == expected
            target = ROOT / ("renderer.py" if role == "renderer" else "input.json")
            save(target, raw)
            admitted[role] = {"path": str(target), "pin": pin(raw), "stamp": read(target)[1]}
        markdown, assessment = ROOT / "current-native-status.md", ROOT / "current-native-status.json"
        rendered = run("render", [sys.executable, "-I", "-B", admitted["renderer"]["path"],
                                  admitted["input"]["path"], "--markdown", str(markdown),
                                  "--json", str(assessment)])
        value = json.loads(read(assessment)[0])
        assert value["schema"] == "hepta.hia.current-status.v1"
        assert value["frozen_sha256"] == payload["frozen_sha256"]
        assert value["all_blockers_closed"] is False and value["identity_complete"] is False
        assert len(value["requirements"]) == 10 and len(value["gates"]) == 32
        assert all(row["status"] == "OPEN" for row in value["requirements"])
        result = json.loads(rendered)
        assert result["all_blockers_closed"] is False
        for role, held in admitted.items():
            raw, current = read(Path(held["path"]))
            assert pin(raw) == held["pin"] and current == held["stamp"]
        assert read(OWNER) == (owner_raw, owner_stamp)
        report["inputs"] = admitted
        report["source_inputs_complete_bytes_and_nine_stamps_unchanged"] = True
        report["original_owner_source"] = {"pin": pin(owner_raw), "stamp": owner_stamp}
        report["original_owner_complete_bytes_and_nine_stamps_unchanged"] = True
        report["outputs"] = {
            "markdown": {"path": str(markdown), **pin(read(markdown)[0])},
            "assessment": {"path": str(assessment), **pin(read(assessment)[0])}}
        report["all_blockers_closed"] = value["all_blockers_closed"]
        report["open_requirements"] = len(value["requirements"])
        report["status"] = "PINNED_STATUS_RENDERED_ALL_TEN_REQUIREMENTS_OPEN"
    except BaseException:
        failure = traceback.format_exc()
        report["error"] = failure
    finally:
        report["elapsed_seconds"] = (time.monotonic_ns() - report["started_ns"]) / 1e9
        identity = save(output / "report.json", report)
        print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                          "report_pin": identity, "product_gate_executed": False}, sort_keys=True), flush=True)
    return 0 if failure is None else 1
