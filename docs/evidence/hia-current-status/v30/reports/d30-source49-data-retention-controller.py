"""Retain one original GitHub artifact and read every member; no artifact code execution."""
import base64
import binascii
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import zipfile

ROOT = Path("/home/alex/HeptaRuntimeTasks/hia-d30-source49-original-retention-a0c846c577cc-v1")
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
    selected = output / "selected"
    selected.mkdir(mode=0o700)
    report = {"schema": "hepta.d30.source49.original-artifact-retention.v1",
              "status": "HOLD", "original_gate_repeated": False, "artifact_code_executed": False,
              "original_gate_passed": False, "source": "cebadcf62caa95c50ba989751963c5edc82b42de",
              "run": 47429008433, "job": 145377049906, "artifact": 15898748863,
              "members": [], "selected": [], "started_ns": time.monotonic_ns()}
    failure = None
    try:
        report["controller"] = pin(read(ROOT / "controller.py")[0])
        assert report["controller"]["git_blob"] == payload["controller_git_blob"]
        artifact = payload["artifact"]
        assert artifact["id"] == 15898748863 and not artifact["expired"]
        assert artifact["workflow_run"]["id"] == 47429008433
        assert artifact["workflow_run"]["head_sha"] == report["source"]
        assert artifact["size_in_bytes"] == 8734518
        assert artifact["digest"] == "sha256:1f05c2f7c5f1f6dc7763f80d14ea669d321f3139447dc6781afb3ec4f7b53b53"
        save(output / "artifact-api.json", artifact)
        owner_raw, owner_stamp = read(OWNER)
        assert pin(owner_raw)["git_blob"] == "6f600ab75894859b9840c0311cc8891a67b6c53a"
        spec = importlib.util.spec_from_file_location("hia_original_data_retention_owner", OWNER)
        owner = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = owner
        spec.loader.exec_module(owner)
        assert read(OWNER) == (owner_raw, owner_stamp)
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LANG", "LC_ALL", "XDG_CONFIG_HOME", "GH_CONFIG_DIR")
               if name in os.environ}
        assert env.get("HOME") == os.environ.get("HOME")
        report["environment_keys"] = sorted(env)
        report["HOME_inherited_unchanged"] = True
        argv = ["/usr/bin/gh", "api", "repos/TrillionniumFoundation/Hepta/actions/artifacts/15898748863/zip"]
        result = owner.run_owned(argv, cwd=str(ROOT), env=env,
            stdout_path=output / "original.zip", stderr_path=output / "download.stderr",
            receipt_path=output / "download.owner.json", qualification_seconds=180, cleanup_seconds=3)
        report["download_owner"] = result
        assert result["status"] == "OWNED_PROCESS_COMPLETED" and result["returncode"] == 0
        assert not result["timed_out"]
        cleanup = result["cleanup"]
        assert cleanup["complete"] and cleanup["leader_reaped"] and cleanup["observed_echild"]
        assert cleanup["remaining_direct_children"] == [] and cleanup["errors"] == []
        assert not cleanup["deadline_exceeded"] and cleanup["elapsed_ns"] <= 3000000000
        raw, original_stamp = read(output / "original.zip")
        report["zip"] = {**pin(raw), "stat": original_stamp}
        assert report["zip"]["bytes"] == artifact["size_in_bytes"]
        assert "sha256:" + report["zip"]["sha256"] == artifact["digest"]
        report["download_stderr"] = pin(read(output / "download.stderr")[0])
        del raw
        decoded = 0
        with zipfile.ZipFile(output / "original.zip") as archive:
            infos = archive.infolist()
            assert len(infos) == 164 and len({item.filename for item in infos}) == 164
            for number, item in enumerate(infos):
                sha = hashlib.sha256()
                blob = hashlib.sha1(b"blob " + str(item.file_size).encode() + b"\0")
                crc = size = 0
                chosen = (item.filename.endswith("/complete/supervisor.json")
                          or "progress" in item.filename
                          or item.filename.endswith("hia-slot-operations-source.log")
                          or item.filename.endswith("qualification-source-freeze.json"))
                held = bytearray() if chosen else None
                with archive.open(item) as stream:
                    while part := stream.read(1 << 20):
                        sha.update(part)
                        blob.update(part)
                        crc = binascii.crc32(part, crc)
                        size += len(part)
                        if chosen:
                            held.extend(part)
                assert size == item.file_size and crc & 0xffffffff == item.CRC
                row = {"path": item.filename, "bytes": size, "sha256": sha.hexdigest(),
                       "git_blob": blob.hexdigest(), "crc32": item.CRC}
                report["members"].append(row)
                decoded += size
                if chosen:
                    target = selected / (str(number).zfill(4) + ".bin")
                    identity = save(target, bytes(held))
                    assert all(identity[key] == row[key] for key in identity)
                    report["selected"].append({**row, "retained_path": str(target)})
        assert decoded == 530441072
        report["member_count"] = 164
        report["all_decoded_bytes"] = decoded
        report["whole_zip_independently_verified"] = True
        report["all_members_complete_crc_sha_git_verified"] = True
        again, after = read(output / "original.zip")
        assert pin(again) == {key: report["zip"][key] for key in ("bytes", "sha256", "git_blob")}
        assert after == original_stamp
        assert read(OWNER) == (owner_raw, owner_stamp)
        report["owner_source"] = {**pin(owner_raw), "stat": owner_stamp}
        report["owner_source_complete_bytes_and_nine_stamps_unchanged"] = True
        report["zip_complete_bytes_and_nine_stamps_unchanged"] = True
        report["status"] = "COMPLETE_ORIGINAL_DATA_RETAINED_GATE_STILL_FAILED"
    except BaseException:
        failure = traceback.format_exc()
        report["error"] = failure
    finally:
        report["elapsed_seconds"] = (time.monotonic_ns() - report["started_ns"]) / 1e9
        identity = save(output / "report.json", report)
        print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                          "report_pin": identity, "original_gate_passed": False}, sort_keys=True), flush=True)
    return 0 if failure is None else 1
