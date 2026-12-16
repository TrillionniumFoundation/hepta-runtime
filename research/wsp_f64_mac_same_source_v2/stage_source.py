# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create a new exact Mac source workspace. Does not compile or run Rust."""
import hashlib
import sys
from pathlib import Path
_COMMON = Path(__file__).resolve().with_name("mac_control_common.py")
_COMMON_RAW = _COMMON.read_bytes()
if len(_COMMON_RAW) != 18237 or hashlib.sha256(_COMMON_RAW).hexdigest() != "653fdcb90df2edf2d0091c59294abf6c52e9ef0ea73282ea5da7afbf00650980":
    raise RuntimeError("SEALED_MAC_CONTROL_COMMON")
exec(compile(_COMMON_RAW, str(_COMMON), "exec"), globals())
import io
import platform
import shutil
import tarfile
import zipfile

def stopped(number, frame):
    raise TimeoutError("STAGE_SIGNAL:" + str(number))

def ensure_parents(root, relative):
    current = root
    for part in relative.parts[:-1]:
        current = current / part
        if not current.exists():
            mkdir(current)
        need(current.resolve(strict=True) == current and current.is_dir(), "SOURCE_PARENT")

def text_log(row):
    return Path(row["stdout"]["path"]).read_text().strip()

def source_rows(raw):
    snapshot = parse(raw)
    need(type(snapshot.get("files")) is list, "SOURCE_SNAPSHOT_SCHEMA")
    result = {}
    for row in snapshot["files"]:
        name = row["path"]
        safe_relative(name)
        need(name not in result and type(row["bytes"]) is int and
             0 <= row["bytes"] <= 67108864 and len(row["sha256"]) == 64,
             "SOURCE_SNAPSHOT_ROW")
        result[name] = row
    need(len(result) == 11040 and sum(x["bytes"] for x in result.values()) == 250180870,
         "COMPLETE_FROZEN_SOURCE_TOTAL")
    return result

def main():
    control = Path(__file__).resolve().parent
    root = control.parent
    cfg = json_file(control / "CONFIG.json", 65536)
    seal = json_file(control / "CONTROL_SEAL.json", 65536)
    started = time.monotonic()
    runner = None
    before = {}
    failure = None
    details = {}
    source_final = None
    try:
        need(root == Path(cfg["task_root"]) and root.resolve(strict=True) == root and
             os.geteuid() == cfg["uid"] and platform.system() == "Darwin" and
             platform.machine() == "arm64" and platform.python_version() == "3.9.6",
             "OBSERVED_MAC_PROFILE")
        for row in seal["files"]:
            identity(control / safe_relative(row["path"]), 1048576, row)
        details["previous_stage_failure"] = identity(cfg["previous_stage_failure"]["path"],
            1048576, cfg["previous_stage_failure"])
        probe = json_file(cfg["resource_probe"]["path"], 16384, cfg["resource_probe"])
        need(probe["status"] == "COMPLETE" and probe["parent_limits_unchanged"] is True and
             probe["original_stage_failure"] == cfg["previous_stage_failure"]["sha256"] and
             [x["result"]["accepted"] for x in probe["rows"]] == [True, False, True],
             "ACTUAL_DARWIN_RESOURCE_OBSERVATION")
        details["resource_probe"] = cfg["resource_probe"]
        details["resource_contract"] = own_limits(180, 900, 536870912, 2147483648, 536870912)
        for sig in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, stopped)
        signal.alarm(600)
        need(shutil.disk_usage(root).free >= 12884901888, "STAGE_DISK_ADMISSION_12GIB")
        identity(Path(sys.executable).resolve(), 33554432, cfg["python"])
        protected = {"runtime_config": cfg["runtime_config"], "clang": cfg["clang"],
                     "xcrun": cfg["xcrun"], **cfg["tools"]}
        for name, row in protected.items():
            before[name] = identity(Path(row["path"]).resolve(), 536870912, row)
        sdk = Path(cfg["sdk_path"])
        need(sdk.is_dir(), "OBSERVED_SDK_DIRECTORY")
        details["sdk"] = {"requested_path": str(sdk), "resolved_path": str(sdk.resolve()),
                          "scope": "Directory identity only; no full SDK digest claim"}
        sdk_stat = os.stat(sdk)
        sdk_id = (sdk_stat.st_dev, sdk_stat.st_ino, sdk_stat.st_mtime_ns, sdk_stat.st_ctime_ns)
        zip_path = Path(cfg["overlay_archive"]["path"])
        _, zip_raw = identity(zip_path, 1048576, cfg["overlay_archive"], True)
        expected_members = {x["path"]: x for x in cfg["overlay_members"]}
        need(len(expected_members) == 32, "EXPECTED_32_OVERLAY_MEMBERS")
        with zipfile.ZipFile(io.BytesIO(zip_raw)) as archive:
            members = archive.infolist()
            need(len(members) == 32 and len({x.filename for x in members}) == 32 and
                 {x.filename for x in members} == set(expected_members), "EXACT_OVERLAY_MEMBER_SET")
            original = {}
            for info in members:
                safe_relative(info.filename)
                need(not info.is_dir() and (info.flag_bits & 1) == 0 and
                     info.file_size == expected_members[info.filename]["bytes"] and
                     info.file_size <= 4194304, "OVERLAY_MEMBER_BOUND")
                raw = archive.read(info)
                need(pin(raw) == {k: expected_members[info.filename][k] for k in ("bytes", "sha256")},
                     "OVERLAY_MEMBER_PIN")
                original[info.filename] = raw
        expected = source_rows(original["originals/SOURCE_SNAPSHOT.json"])
        overlays = {k[len("overlay/"):]: v for k, v in original.items() if k.startswith("overlay/")}
        need(len(overlays) == 29 and sum(len(x) for x in overlays.values()) == 420029,
             "EXACT_29_OVERLAYS")
        for name, raw in overlays.items():
            need(name in expected and pin(raw) == {k: expected[name][k] for k in ("bytes", "sha256")},
                 "OVERLAY_SNAPSHOT_JOIN")
        evidence = root / "originals"
        mkdir(evidence)
        for name, raw in original.items():
            if name.startswith("originals/"):
                write_new(evidence / name.split("/", 1)[1], raw, 4194304)
        git = Path(cfg["git_path"])
        details["git_before"] = {"path": str(git), **identity(git.resolve(), 536870912)}
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("GIT_"):
                env.pop(key, None)
        env.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_COUNT="0",
                   GIT_LFS_SKIP_SMUDGE="1", PATH="/usr/bin:/bin:/usr/sbin:/sbin")
        temporary = root / "tmp"
        mkdir(temporary)
        env.update(TMPDIR=str(temporary), TMP=str(temporary), TEMP=str(temporary))
        runner = Runner(root / "stage_logs", started + 600, env, 16777216)
        repo = root / "base_repo"
        mkdir(repo)
        prefix = [str(git), "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null"]
        runner.run("GIT_INIT", prefix + ["init", "--quiet", str(repo)], root, 15, 10, 2147483648, True)
        runner.run("GIT_FETCH", prefix + ["-C", str(repo), "fetch", "--depth=1", "--no-tags",
                   cfg["public_repository"], cfg["base_commit"]], root, 480, 180, 2147483648, True)
        commit = runner.run("GIT_COMMIT", prefix + ["-C", str(repo), "rev-parse",
                            "FETCH_HEAD^{commit}"], root, 10, 5, 2147483648, True)
        tree = runner.run("GIT_TREE", prefix + ["-C", str(repo), "rev-parse",
                          cfg["base_commit"] + "^{tree}"], root, 10, 5, 2147483648, True)
        need(text_log(commit) == cfg["base_commit"] and text_log(tree) == cfg["base_tree"],
             "EXACT_PUBLIC_GIT_COMMIT_AND_TREE")
        listing = runner.run("GIT_FILES", prefix + ["-C", str(repo), "ls-tree", "-r", "-z",
                             cfg["base_commit"]], root, 15, 10, 2147483648, True, 4194304)
        base = {}
        for entry in Path(listing["stdout"]["path"]).read_bytes().split(b"\0"):
            if not entry:
                continue
            header, raw_name = entry.split(b"\t", 1)
            mode, kind, object_id = header.decode("ascii").split(" ")
            name = raw_name.decode("utf-8")
            safe_relative(name)
            need(mode in ("100644", "100755") and kind == "blob" and name not in base,
                 "GIT_REGULAR_SOURCE_ONLY")
            base[name] = {"mode": mode, "git_sha1": object_id}
        need(len(base) == 11014 and set(expected) == set(base) | set(overlays),
             "COMPLETE_BASE_PLUS_OVERLAY_SET")
        tar_path = root / "BASE.original.tar"
        need(not tar_path.exists() and not tar_path.is_symlink(), "CREATE_ONLY_BASE_TAR")
        runner.run("GIT_ARCHIVE", prefix + ["-C", str(repo), "archive", "--format=tar",
                   "--output=" + str(tar_path), cfg["base_commit"]],
                   root, 60, 45, 2147483648, True)
        details["base_archive"] = {"path": str(tar_path), **identity(tar_path, 536870912)}
        workspace = root / "workspace"
        mkdir(workspace)
        seen = set()
        base_bytes = 0
        with tarfile.open(tar_path, "r:") as archive:
            count = 0
            for member in archive:
                count += 1
                need(count <= 30000, "BASE_TAR_MEMBER_LIMIT")
                name = member.name.rstrip("/") if member.isdir() else member.name
                relative = safe_relative(name)
                if member.isdir():
                    need(member.size == 0, "TAR_DIRECTORY_SIZE")
                    continue
                need(member.isfile() and name in base and name not in seen and
                     0 <= member.size <= 67108864, "BASE_REGULAR_MEMBER")
                seen.add(name)
                base_bytes += member.size
                source = archive.extractfile(member)
                need(source is not None, "BASE_MEMBER_STREAM")
                digest = hashlib.sha1(("blob %d\0" % member.size).encode())
                target = None
                target_digest = hashlib.sha256()
                if name not in overlays:
                    ensure_parents(workspace, relative)
                    target = os.open(workspace / relative,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700 if base[name]["mode"] == "100755" else 0o600)
                read = 0
                try:
                    while True:
                        raw = source.read(1048576)
                        if not raw:
                            break
                        read += len(raw)
                        need(read <= member.size, "BASE_MEMBER_SIZE")
                        digest.update(raw)
                        target_digest.update(raw)
                        if target is not None:
                            view = memoryview(raw)
                            while view:
                                wrote = os.write(target, view)
                                need(wrote > 0, "BASE_MEMBER_WRITE")
                                view = view[wrote:]
                    if target is not None:
                        os.fsync(target)
                finally:
                    source.close()
                    if target is not None:
                        os.close(target)
                need(read == member.size and digest.hexdigest() == base[name]["git_sha1"],
                     "GIT_BLOB_IDENTITY")
                if name not in overlays:
                    need(read == expected[name]["bytes"] and
                         target_digest.hexdigest() == expected[name]["sha256"], "BASE_FINAL_SNAPSHOT_PIN")
                    syncdir((workspace / relative).parent)
        need(seen == set(base) and base_bytes == 249982786, "COMPLETE_BASE_SOURCE_COUNTS")
        for name, raw in overlays.items():
            relative = safe_relative(name)
            ensure_parents(workspace, relative)
            write_new(workspace / relative, raw, 1048576)
        source_final = inventory(workspace, expected)
        need(source_final == {"files": 11040, "bytes": 250180870}, "WHOLE_SOURCE_ACCEPTANCE")
        for name, row in protected.items():
            need(identity(Path(row["path"]).resolve(), 536870912, row) == before[name],
                 "PROTECTED_INPUT_CHANGED")
        need(identity(git.resolve(), 536870912) == {k: details["git_before"][k] for k in ("bytes", "sha256")},
             "GIT_IMAGE_CHANGED")
        identity(zip_path, 1048576, cfg["overlay_archive"])
        sdk_stat = os.stat(sdk)
        need(sdk_id == (sdk_stat.st_dev, sdk_stat.st_ino, sdk_stat.st_mtime_ns, sdk_stat.st_ctime_ns),
             "SDK_DIRECTORY_CHANGED")
    except BaseException as exc:
        failure = {"type": type(exc).__name__, "message": str(exc)[:4000]}
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(20)
        clean = runner.finish() if runner is not None else True
        passed = failure is None and clean and source_final == {"files": 11040, "bytes": 250180870}
        result = {"schema": "wsp-f64-mac-same-source-stage.v1",
            "status": "SOURCE_READY_NOT_COMPILED" if passed else "FAILED_OR_PARTIAL",
            "failure": failure, "task_root": str(root), "workspace": str(root / "workspace"),
            "source": source_final, "source_snapshot": cfg["source_snapshot"],
            "base_commit": cfg["base_commit"], "base_tree": cfg["base_tree"],
            "observed_metadata_authority": cfg["observed_metadata_authority"],
            "overlay_archive": cfg["overlay_archive"], "controls": seal["files"],
            "protected_before": before, "details": details,
            "commands": runner.rows if runner is not None else [],
            "direct_children_reaped_and_groups_absent": clean,
            "descendant_scope": "Fixed trusted child process groups; escaped sessions not claimed.",
            "wall_seconds": time.monotonic() - started, "Rust_builds": 0, "tests": 0,
            "native_calls": 0, "model_calls": 0, "production_registration": False,
            "remote_refs_changed": False, "configuration_written": False, "automatic_retry": False}
        role = write_new(root / "STAGE_RESULT.json", canonical(result), 1048576)
        request_role = None
        if passed:
            request = {"host": "mac", "executable": cfg["python"]["path"],
                "args": ["-I", "-B", "-u", str(control / "qualify_mac.py"),
                         "--stage-sha256", role["sha256"]],
                "cwd": str(root),
                "idempotency_key": "wsp-f64-mac-new25-qualification-20261215-5177-v2",
                "timeout_seconds": 2460}
            request_role = write_new(root / "UNEXECUTED_QUALIFICATION_REQUEST.json", canonical(request))
        print(canonical({"status": result["status"], "STAGE_RESULT": role,
                         "unexecuted_qualification": request_role, "Rust_builds": 0}).decode(), end="")
        signal.alarm(0)
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
