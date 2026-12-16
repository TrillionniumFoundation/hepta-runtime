# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only source/support stage and one exact public shallow compiler fetch."""
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import sys
import time
from common import (check, directory_sync, new_directory, observed_usage, pin,
    profile, read_regular, require, run_git, strict_json, verify_compiler_files,
    write_json, write_new, bounded_identity)

def main(package, publication_commit):
    require(type(publication_commit) is str and len(publication_commit) == 40
            and all(c in "0123456789abcdef" for c in publication_commit),
            "root-verified publication commit required")
    require(package["schema"] == "wsp-f64-ai395-control-carrier-v1", "carrier schema")
    rows = package["files"]
    require(type(rows) is list and 20 <= len(rows) <= 40, "bounded source inventory")
    files = {}
    for row in rows:
        require(set(row) == {"path", "content", "bytes", "sha256"}, "source row keys")
        name = row["path"]
        require(type(name) is str and not name.startswith("/") and name not in files
                and all(p not in ("", ".", "..") for p in name.split("/")),
                "source relative namespace")
        raw = row["content"].encode("utf-8")
        require(pin(raw) == {"bytes": row["bytes"], "sha256": row["sha256"]},
                "source content differs")
        files[name] = raw
    p = strict_json(files["control/CONTROL_PROTOCOL.json"])
    require(set(files) == set(p["staged_files"]) | {"control/CONTROL_PROTOCOL.json"},
            "complete stage inventory differs")
    for name, identity in p["staged_files"].items():
        require(pin(files[name]) == identity, "protocol source pin differs")
    require(p["task_root"] == "/home/qq/wsp_hia_f64_bias_projection_20261215_5177_v1"
            and p["compiler"]["commit"] == "4eb5d1242f49745f5bceb2134e2db5f189952478"
            and p["compiler"]["url"] == "https://github.com/TrillionniumFoundation/Hepta.git",
            "frozen task/repository")
    actual_profile = profile(p)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_FSIZE, (128 << 20, 128 << 20))
    started = time.monotonic()
    def alarm_handler(signum, frame):
        raise TimeoutError("165s stage acceptance/alarm")
    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(165)
    root = Path(p["task_root"])
    require(root.parent.resolve(strict=True) == root.parent, "stable task parent")
    require(shutil.disk_usage(root.parent).free >= (768 << 20), "stage disk admission")
    git = shutil.which("git")
    cc = shutil.which("cc")
    require(git is not None and cc is not None, "existing Git and C linker driver required")
    tools = {name: {"path": str(Path(path).resolve(strict=True)),
                    "image": bounded_identity(Path(path).resolve(strict=True), 64 << 20)}
             for name, path in (("git", git), ("cc", cc))}
    root = new_directory(root)
    ledger = new_directory(root/"stage_attempt_v1")
    step = attempted = returned = 0
    error = None
    try:
        write_json(ledger/"CLAIM.json", {"key": p["keys"]["stage"],
            "publication_commit": publication_commit, "source_carrier": package["source_origin"],
            "compiler_commit": p["compiler"]["commit"], "compiler_tree": p["compiler"]["tree"],
            "build_calls": 0, "native_calls": 0, "no_retry": True})
        for name, raw in files.items():
            write_new(root/name, raw)
        source = root/"source"
        seal_raw = files["source/SOURCE_SEAL.json"]
        require(pin(seal_raw) == p["source_seal"], "v1 source seal differs")
        seal = strict_json(seal_raw)
        for name, identity in seal["files"].items():
            check(source/name, identity)
        require({name.removeprefix("source/") for name in files if name.startswith("source/")}
                == set(seal["files"]) | {"SOURCE_SEAL.json"}, "original seventeen sources")
        compiler = new_directory(root/"Hepta")
        tree = strict_json(files["control/COMPILER_TREE.json"])
        require(tree["commit"] == p["compiler"]["commit"] and tree["tree"] == p["compiler"]["tree"],
                "original compiler tree manifest")
        log_root = new_directory(ledger/"git_logs")
        deadline = started + 155
        def git_run(args, timeout=15):
            nonlocal step, attempted, returned
            step += 1
            attempted += 1
            result = run_git(tools["git"]["path"], args, compiler,
                             log_root, step, timeout, deadline)
            returned += 1
            return result
        git_run(["init", "--template="])
        git_run(["remote", "add", "origin", p["compiler"]["url"]])
        git_run(["fetch", "--no-tags", "--depth=1", "origin", p["compiler"]["commit"]], 90)
        git_run(["checkout", "--detach", "FETCH_HEAD"], 25)
        require(git_run(["rev-parse", "HEAD"]).decode().strip() == tree["commit"], "exact HEAD")
        require(git_run(["rev-parse", "HEAD^{tree}"]).decode().strip() == tree["tree"], "exact tree")
        require(git_run(["rev-parse", "--is-shallow-repository"]).decode().strip() == "true",
                "shallow history required")
        require(git_run(["rev-list", "--count", "HEAD"]).decode().strip() == "1",
                "no full history")
        listing = git_run(["ls-tree", "-r", "-z", "--full-tree", "HEAD"], 15)
        observed = {}
        for row in listing.split(b"\0"):
            if not row:
                continue
            meta, path = row.split(b"\t", 1)
            mode, kind, oid = meta.decode("ascii").split()
            require(kind == "blob", "no gitlink")
            observed[path.decode("utf-8")] = (mode, oid)
        expected = {row[0]: (row[1], row[2]) for row in tree["rows"]}
        require(observed == expected, "complete ls-tree inventory differs")
        verified = verify_compiler_files(compiler, tree)
        require(not git_run(["status", "--porcelain", "--untracked-files=all"]).strip(),
                "fresh checkout is not clean")
        for name, raw in files.items():
            check(root/name, pin(raw))
        usage = observed_usage(root)
        require(shutil.disk_usage(root).free >= (256 << 20), "post-stage free space")
        require(time.monotonic()-started <= 160, "160s stage acceptance")
        result = {"schema": "wsp-f64-ai395-stage-result-v1", "status": "STAGED_NOT_BUILT",
            "key": p["keys"]["stage"], "publication_commit": publication_commit,
            "runtime": actual_profile, "tools": tools,
            "task_root": str(root), "compiler_root": str(compiler),
            "source_root": str(source), "support_root": str(root/"support"),
            "compiler_commit": tree["commit"], "compiler_tree": tree["tree"],
            "compiler_complete_verification": verified, "shallow_commits": 1,
            "source_seal": p["source_seal"], "control_protocol": pin(files["control/CONTROL_PROTOCOL.json"]),
            "source_files": {name: pin(raw) for name, raw in files.items()},
            "git_launch_attempts": attempted, "git_returns": returned,
            "storage_observation": usage, "acceptance_wall_seconds": time.monotonic()-started,
            "build_calls": 0, "native_calls": 0, "model_calls": 0,
            "old_qualification_calls": 0, "existing_checkout_modified": False}
        identity = write_json(ledger/"RESULTS.json", result)
        write_json(ledger/"COMPLETE.json", {"status": result["status"], "result": identity})
        print(json.dumps({"status": result["status"], "result": identity,
                          "git_launch_attempts": attempted, "git_returns": returned}, sort_keys=True))
    except BaseException as exception:
        error = {"type": type(exception).__name__, "message": str(exception)[:4096]}
        write_json(ledger/"FAILURE.json", {"status": "STAGE_FAILED_OR_UNRESOLVED_RETAINED",
            "error": error, "git_launch_attempts": attempted, "git_returns": returned,
            "native_calls": 0, "build_calls": 0, "no_retry": True})
        raise
    finally:
        signal.alarm(0)
        directory_sync(ledger)
