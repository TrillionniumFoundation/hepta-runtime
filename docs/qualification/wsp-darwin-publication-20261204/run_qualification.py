#!/usr/bin/env python3
"""Isolated real-process storage tests; no online service, config, or model use."""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import select
import shutil
import signal
import subprocess
import time
import traceback


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, required=True)
    parser.add_argument("--root", type=pathlib.Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    root = args.root
    root.mkdir(mode=0o700, exist_ok=False)
    root = root.resolve(strict=True)
    records = []
    checks = []
    start = time.monotonic()

    def env(extra=None):
        result = os.environ.copy()
        for key in list(result):
            if key.startswith("Q_"):
                del result[key]
        result.update(extra or {})
        return result

    def run(op, path, extra=None, expected=0):
        began = time.monotonic()
        p = subprocess.run([str(binary), op, str(path)], env=env(extra),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=20)
        record = {"operation": op, "case": path.name, "exit_code": p.returncode,
                  "elapsed_seconds": time.monotonic()-began,
                  "stdout": p.stdout, "stderr": p.stderr,
                  "qualification_injection": extra or {}}
        records.append(record)
        if expected == "failure":
            assert p.returncode != 0, record
        else:
            assert p.returncode == expected, record
        return json.loads(p.stdout) if p.returncode == 0 else record

    def prepare(name):
        path = root / name
        run("prepare", path)
        return path

    def complete(path, key="patch-v1"):
        return (path / "journal" / (key + "-complete.json")).exists()

    def final_bytes(path, key="patch-v1"):
        return (path / "artifacts" / key / "model.bin").read_bytes()

    def paused(op, path, point, extra=None):
        settings = {"Q_PAUSE_AT": point}
        settings.update(extra or {})
        p = subprocess.Popen([str(binary), op, str(path)], env=env(settings),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        ready, _, _ = select.select([p.stdout], [], [], 15)
        assert ready, "pause marker timeout"
        line = p.stdout.readline()
        assert json.loads(line) == {"paused": point}, (line, p.poll())
        return p

    def resume(p, path, should_pass):
        out, err = p.communicate("resume\n", timeout=20)
        record = {"operation": "paused/resumed", "case": path.name,
                  "exit_code": p.returncode, "stdout": out, "stderr": err}
        records.append(record)
        assert (p.returncode == 0) == should_pass, record
        return json.loads(out) if p.returncode == 0 else record

    def case(name, operation):
        began = time.monotonic()
        try:
            detail = operation()
            checks.append({"name": name, "passed": True,
                           "elapsed_seconds": time.monotonic()-began,
                           "detail": detail})
        except Exception as error:
            checks.append({"name": name, "passed": False,
                           "elapsed_seconds": time.monotonic()-began,
                           "error": repr(error), "traceback": traceback.format_exc()})

    case("native_syscall_and_permissions_microtests",
         lambda: run("microtests", root / "microtests"))

    def roundtrip():
        path = prepare("roundtrip")
        original = (path / "source.bin").read_bytes()
        first = run("patch", path)
        target = final_bytes(path)
        replay = run("patch", path)
        restored = run("restore", path)
        assert first["reused"] is False and replay["reused"] is True
        assert target != original and final_bytes(path, "restore-v1") == original
        assert (path / "source.bin").read_bytes() == original
        assert first["target_sha256"] == restored["source_sha256"]
        assert first["source_sha256"] == restored["target_sha256"]
        return {"original_sha256": sha(original), "target_sha256": sha(target),
                "inverse_all_bytes_exact": True, "same_request_reused": True}
    case("full_hash_inverse_and_same_request_replay", roundtrip)

    for point in ["after_intent", "after_model", "after_manifest", "after_stage_sync",
                  "after_rename", "after_publish_sync", "after_complete"]:
        def crash(point=point):
            path = prepare("kill_" + point)
            run("patch", path, {"Q_KILL_AT": point}, expected=-signal.SIGKILL)
            before = complete(path)
            result = run("patch", path)
            assert complete(path) and result["full_bytes_verified"]
            run("restore", path)
            assert final_bytes(path, "restore-v1") == (path / "source.bin").read_bytes()
            return {"SIGKILL_observed": True, "complete_before_replay": before,
                    "recovered_publication": result["recovered_publication"],
                    "restored_all_bytes": True}
        case("process_crash_recovery_" + point, crash)

    for point in ["model_sync", "manifest_sync", "stage_sync", "rename",
                  "published_sync", "complete"]:
        def injected_error(point=point):
            path = prepare("error_" + point)
            run("patch", path, {"Q_ERROR_AT": point}, expected="failure")
            assert not complete(path), "failure incorrectly completed"
            exists = (path / "artifacts" / "patch-v1").exists()
            result = run("patch", path)
            assert complete(path) and result["full_bytes_verified"]
            return {"injected_errno": "ENOTSUP" if point == "rename" else "EIO",
                    "publication_existed_after_failure": exists,
                    "no_completion_on_error": True, "retry_reverified_and_synced": True}
        case("injected_fail_closed_" + point, injected_error)

    def source_mutation():
        path = prepare("source_mutation")
        p = paused("patch", path, "source_read")
        with (path / "source.bin").open("r+b") as f:
            f.seek(0)
            f.write(b"changed!")
            f.flush()
            os.fsync(f.fileno())
        result = resume(p, path, False)
        assert not complete(path) and not (path / "artifacts" / "patch-v1").exists()
        return {"metadata_change_rejected_before_publication": True, "error": result["stderr"]}
    case("noncooperating_source_writer", source_mutation)

    def collision():
        path = prepare("noncooperating_destination")
        p = paused("patch", path, "before_rename")
        destination = path / "artifacts" / "patch-v1"
        destination.mkdir(mode=0o700)
        marker = destination / "unrelated"
        marker.write_bytes(b"external actor owns this")
        marker.chmod(0o600)
        result = resume(p, path, False)
        assert marker.read_bytes() == b"external actor owns this" and not complete(path)
        assert set(x.name for x in destination.iterdir()) == {"unrelated"}
        return {"external_destination_preserved": True, "error": result["stderr"]}
    case("noncooperating_destination_creation", collision)

    def parent_rebind():
        path = prepare("parent_rebind")
        p = paused("patch", path, "before_rename")
        held = root / "parent_rebind_held"
        path.rename(held)
        path.mkdir(mode=0o700)
        result = resume(p, path, False)
        assert not list(path.iterdir()) and not complete(held)
        return {"replacement_directory_unmodified": True, "error": result["stderr"]}
    case("parent_inode_replacement_before_publication", parent_rebind)

    def post_publish_rebind():
        path = prepare("post_publish_rebind")
        p = paused("patch", path, "after_rename")
        held = root / "post_publish_rebind_held"
        outside = root / "outside_symlink_target"
        outside.mkdir(mode=0o700)
        path.rename(held)
        path.symlink_to(outside, target_is_directory=True)
        result = resume(p, path, False)
        assert not list(outside.iterdir()) and not complete(held)
        assert (held / "artifacts" / "patch-v1").is_dir()
        return {"outside_unmodified": True, "published_but_unacknowledged": True,
                "error": result["stderr"]}
    case("parent_symlink_replacement_after_publication", post_publish_rebind)

    def flock():
        path = prepare("flock")
        p = paused("patch", path, "locked")
        failed = run("patch", path, expected="failure")
        first = resume(p, path, True)
        second = run("patch", path)
        assert not first["reused"] and second["reused"]
        return {"different_process_lock_blocked": True, "retry_reused": True,
                "blocked_error": failed["stderr"]}
    case("cross_process_flock_serialization", flock)

    for kind in ["model_bytes", "manifest_bytes", "intent_bytes", "missing_artifact", "hardlink"]:
        def replay_tamper(kind=kind):
            path = prepare("tamper_" + kind)
            run("patch", path)
            artifact = path / "artifacts" / "patch-v1"
            if kind == "model_bytes":
                with (artifact / "model.bin").open("r+b") as f:
                    f.write(b"altered!")
            elif kind == "manifest_bytes":
                (artifact / "manifest.json").write_bytes(b"{}")
            elif kind == "intent_bytes":
                (path / "journal" / "patch-v1-intent.json").write_bytes(b"{}")
            elif kind == "missing_artifact":
                artifact.rename(path / "artifacts" / "held-completed-artifact")
            elif kind == "hardlink":
                os.link(artifact / "model.bin", path / "extra-link")
            result = run("patch", path, expected="failure")
            if kind == "missing_artifact":
                assert not artifact.exists(), "completed missing artifact was silently recreated"
            return {"replay_rejected": True, "error": result["stderr"]}
        case("retained_replay_tamper_" + kind, replay_tamper)

    for repeat in range(3):
        def race(repeat=repeat):
            path = root / ("exclusive_race_%d" % repeat)
            path.mkdir(mode=0o700)
            source = {}
            processes = []
            for index in range(8):
                name = "source_%d" % index
                raw = ("publisher %d iteration %d\n" % (index, repeat)).encode()
                with (path / name).open("xb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                (path / name).chmod(0o600)
                source[name] = raw
                processes.append((name, paused("race", path, "race_ready", {"Q_RACE_SOURCE":name})))
            for _, p in processes:
                p.stdin.write("resume\n")
                p.stdin.flush()
            wins = []
            for name, p in processes:
                out, err = p.communicate(timeout=20)
                records.append({"operation":"eight_process_exclusive_race", "case":path.name,
                                "source":name,"exit_code":p.returncode,"stdout":out,"stderr":err})
                if p.returncode == 0:
                    wins.append(name)
                else:
                    assert "exists" in err.lower(), err
                    assert (path/name).read_bytes() == source[name]
            assert len(wins) == 1, wins
            assert (path/"winner").read_bytes() == source[wins[0]]
            assert not (path/wins[0]).exists()
            return {"publishers":8,"winners":1,"losers_preserved":7,
                    "winner_sha256":sha(source[wins[0]])}
        case("eight_process_no_clobber_race_%d" % repeat, race)

    report = {"schema":"hepta.darwin.publication.qualification.v1",
              "binary_sha256":sha(binary.read_bytes()), "platform":platform.platform(),
              "python":platform.python_version(), "root":str(root),
              "elapsed_seconds":time.monotonic()-start, "checks":checks,
              "passed":sum(c["passed"] for c in checks), "total":len(checks),
              "all_passed":all(c["passed"] for c in checks), "process_records":records,
              "scope":{"synthetic_storage_fixture":True,"actual_runtime_owner_tests":False,
                       "actual_device_power_cut":False,"fsync_errors_are_injected":True,
                       "physical_model_quality_evaluated":False,"live_runtime_changed":False}}
    (root/"qualification-results.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({key:report[key] for key in ["binary_sha256","platform","elapsed_seconds","passed","total","all_passed"]}))
    for check in checks:
        if not check["passed"]:
            print(json.dumps(check))
    raise SystemExit(0 if report["all_passed"] else 1)


if __name__ == "__main__":
    main()
