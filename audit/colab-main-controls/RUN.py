"""Observe the unchanged Colab 91 tests and 12 pinned-SDK controls.

This external component uses one exact Runtime Colab directory. It does not
authorize accounts, allocate runtimes, execute science, qualify the complete
Runtime/Core pair, or publish a release. Dependency preparation is separate
from both original test commands; all three use the unchanged 180/+3 owner.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback

SCHEMA = "hepta.audit.colab-main-offline91-pinned-sdk12.v1"
WHOLE_SECONDS = 570
FILE_LIMIT = 512 << 20
TOTAL_LIMIT = 16 << 30
COUNT_LIMIT = 65536
OWNER_SHA = "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea"
SCOPE = {
    "live_provider_qualified": False, "credentials_loaded": False,
    "runtime_allocation_requested": False, "science_executions": 0,
    "native_hia_executions": 0, "final_runtime_tuple": None,
    "whole_runtime_qualified": False, "source_qualification_transferred": False,
}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def now(deadline):
    require(time.monotonic_ns() < deadline, "component absolute deadline exhausted")


def native(st):
    return {key: int(getattr(st, "st_" + key)) for key in
            ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns")}


def read_file(path, deadline, retain=False):
    now(deadline)
    path = Path(path)
    a = path.lstat()
    require(stat.S_ISREG(a.st_mode), "captured input must be a regular file: " + str(path))
    require(0 <= a.st_size <= FILE_LIMIT, "captured file exceeds explicit component bound")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    digest, parts, size = hashlib.sha256(), [], 0
    try:
        require(native(os.fstat(fd)) == native(a), "open file identity changed")
        while True:
            now(deadline)
            block = os.read(fd, 1 << 20)
            if not block:
                break
            size += len(block)
            require(size <= FILE_LIMIT, "captured file grew beyond bound")
            digest.update(block)
            if retain:
                parts.append(block)
        require(size == a.st_size and native(os.fstat(fd)) == native(a)
                and native(path.lstat()) == native(a), "captured file changed during complete read")
    finally:
        os.close(fd)
    return {"path": str(path), "bytes": size, "sha256": digest.hexdigest(),
            "native9": native(a)}, b"".join(parts) if retain else None


def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        require(stream.write(raw) == len(raw), "evidence write incomplete")
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def make_dir(path):
    require(path.is_absolute() and path.parent.resolve() == path.parent and not path.exists(),
            "new canonical private directory required")
    path.mkdir(mode=0o700)
    require(path.resolve() == path and stat.S_IMODE(path.stat().st_mode) == 0o700,
            "private directory differs")


def tree_snapshot(root, deadline):
    root = Path(root)
    require(root.resolve() == root and root.is_dir(), "canonical snapshot root required")
    rows, total = {}, 0
    for current, dirs, files in os.walk(root, followlinks=False):
        now(deadline)
        dirs.sort()
        files.sort()
        for name in list(dirs) + files:
            path = Path(current) / name
            relative = path.relative_to(root).as_posix()
            st = path.lstat()
            require(len(rows) < COUNT_LIMIT, "snapshot count exceeds bound")
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(path)
                resolved = path.resolve(strict=True)
                row = {"kind": "symlink", "native9": native(st), "target": target,
                       "resolved": str(resolved)}
                if resolved.is_file():
                    row["target_file"], _ = read_file(resolved, deadline)
                    total += row["target_file"]["bytes"]
                else:
                    require(resolved.is_dir(), "snapshot link target is neither file nor directory")
                    row["target_directory_native9"] = native(resolved.stat())
                require(native(path.lstat()) == native(st) and os.readlink(path) == target
                        and path.resolve(strict=True) == resolved, "snapshot alias changed")
                rows[relative] = row
                if name in dirs:
                    dirs.remove(name)
            elif stat.S_ISDIR(st.st_mode):
                rows[relative] = {"kind": "directory", "native9": native(st)}
            elif stat.S_ISREG(st.st_mode):
                row, _ = read_file(path, deadline)
                rows[relative] = {"kind": "file", **row}
                total += row["bytes"]
            else:
                raise RuntimeError("unsupported snapshot entry: " + str(path))
            require(total <= TOTAL_LIMIT, "snapshot complete-byte bound exceeded")
    now(deadline)
    return {"root": str(root), "entries": rows, "count": len(rows), "file_bytes": total}


def git(root, args, deadline):
    now(deadline)
    completed = subprocess.run(["/usr/bin/git", "-C", str(root), *args],
        stdin=subprocess.DEVNULL, capture_output=True, check=False,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0"},
        timeout=min(20, max(0.001, (deadline - time.monotonic_ns()) / 1e9)))
    require(completed.returncode == 0 and not completed.stderr, "exact Git observation failed")
    return completed.stdout


def capture_source(root, plan, deadline):
    selected = plan["source"]
    head = git(root, ["rev-parse", "HEAD"], deadline).decode().strip()
    tree = git(root, ["rev-parse", "HEAD^{tree}"], deadline).decode().strip()
    parents = git(root, ["show", "-s", "--format=%P", "HEAD"], deadline).decode().strip().split()
    require(head == selected["head"] and tree == selected["tree"]
            and parents == selected["parents"], "selected source commit/tree/ordered parents differ")
    raw_commit = git(root, ["cat-file", "commit", head], deadline)
    require(hashlib.sha1(b"commit " + str(len(raw_commit)).encode() + b"\0" + raw_commit).hexdigest() == head,
            "actual raw Git commit differs")
    prefix = "tools/cloud-compute/colab"
    package = root / prefix
    require(package.resolve() == package and package.is_dir(), "ordinary Colab source directory required")
    require(sorted(p.name for p in package.iterdir()) == sorted(plan["files"]), "complete Colab directory differs")
    tracked = {}
    for item in git(root, ["ls-tree", "-r", "-z", "HEAD", "--", prefix], deadline).split(b"\0"):
        if not item:
            continue
        meta, path = item.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        relative = path.decode("utf-8")
        require(relative.startswith(prefix + "/") and kind == "blob", "source tree entry differs")
        name = relative[len(prefix) + 1:]
        require("/" not in name and name not in tracked, "source directory is not the frozen complete closure")
        tracked[name] = (mode, oid)
    require(set(tracked) == set(plan["files"]), "Git source closure differs")
    rows, bodies = {}, {}
    for name, expected in sorted(plan["files"].items()):
        row, raw = read_file(package / name, deadline, True)
        require(row["bytes"] == expected["bytes"] and row["sha256"] == expected["sha256"]
                and tracked[name] == (expected["mode"], expected["git_blob"]),
                "source full-byte/declared Git pin differs: " + name)
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected["git_blob"],
                "actual source Git blob differs: " + name)
        rows[name], bodies[name] = row, raw
    return {"head": head, "tree": tree, "parents": parents, "files": rows,
            "raw_commit": base64.b64encode(raw_commit).decode()}, bodies


def load_owner(path, deadline):
    row, raw = read_file(path, deadline, True)
    require(row["sha256"] == OWNER_SHA and len(raw) == 21476, "unchanged original owner source required")
    spec = importlib.util.spec_from_file_location("colab_original_process_owner", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    require(Path(module.__file__).resolve() == path and module.QUALIFICATION_SECONDS == 180
            and module.CLEANUP_SECONDS == 3, "original owner identity/budgets differ")
    return module, row


def observed_command(argv, cwd, env, output, deadline):
    make_dir(output)
    request = {"argv": argv, "cwd": str(cwd), "environment": dict(env),
               "parent_pid": os.getpid(), "deadline_ns": deadline}
    save(output / "REQUEST.json", wire(request))
    result = {"argv": argv, "returncode": None, "timed_out": False}
    started = time.monotonic_ns()
    process = None
    try:
        with (output / "stdout.log").open("xb") as stdout, (output / "stderr.log").open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, close_fds=True)
            result["pid"] = process.pid
            process.wait(timeout=max(0.001, (deadline - time.monotonic_ns()) / 1e9))
        result["returncode"] = process.returncode
        require(process.returncode == 0, "dependency preparation command failed")
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        raise
    finally:
        result["elapsed_ns"] = time.monotonic_ns() - started
        if process is not None:
            result["returncode"] = process.poll()
        save(output / "RESULT.json", wire(result))
    return result


def prepare_sdk(input_path, expected_sha):
    raw = input_path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected_sha, "SDK preparation input differs")
    data = json.loads(raw)
    owner_request = json.loads(Path(data["owner_request"]).read_bytes())
    require(owner_request["qualification_seconds"] == 180 and owner_request["cleanup_seconds"] == 3
            and owner_request["implementation_sha256"] == OWNER_SHA
            and owner_request["command"] == [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                             "--prepare-sdk", str(input_path), "--input-sha256", expected_sha],
            "actual SDK child/owner request relation differs")
    deadline = owner_request["deadline_ns"] - 1_000_000_000
    work, output = Path(data["work"]), Path(data["output"])
    package, env = Path(data["package"]), data["environment"]
    python = work / "venv" / "bin" / "python"
    commands = [
        [sys.executable, "-I", "-B", "-m", "venv", "--copies", str(work / "venv")],
        [str(python), "-I", "-B", "-m", "pip", "install", "--disable-pip-version-check",
         "--no-input", "--no-cache-dir", "--constraint", str(package / "requirements.constraints.txt"),
         "--requirement", str(package / "requirements.resolved.txt"), "--report", str(output / "PIP_INSTALL.json")],
        [str(python), "-I", "-B", "-m", "pip", "check"],
        [str(python), "-I", "-B", "-m", "pip", "freeze", "--all"],
    ]
    results = []
    try:
        for index, argv in enumerate(commands):
            results.append(observed_command(argv, work, env, output / ("command-%02d" % index), deadline))
    finally:
        save(output / "PREPARATION.json", wire({"schema": SCHEMA + ".sdk-preparation",
            "commands": results, "venv": str(work / "venv"), "complete": len(results) == 4}))
    return 0


def owner_gate(module, label, argv, cwd, env, output, deadline):
    require(deadline - time.monotonic_ns() >= 185_000_000_000,
            "full unchanged owner envelope no longer fits the component deadline")
    directory = output / label
    make_dir(directory)
    receipt = directory / "OWNER.json"
    returned = module.run_owned(argv, cwd=cwd, env=env,
        stdout_path=directory / "stdout.log", stderr_path=directory / "stderr.log",
        receipt_path=receipt, qualification_seconds=180, cleanup_seconds=3)
    save(directory / "RETURNED.json", wire(returned))
    records = {}
    for name in ("OWNER.json", "OWNER.json.request.json", "OWNER.json.stdout.log",
                 "OWNER.json.stderr.log", "stdout.log", "stderr.log", "RETURNED.json"):
        records[name], _ = read_file(directory / name, deadline)
    persisted = json.loads(receipt.read_bytes())
    request = json.loads((directory / "OWNER.json.request.json").read_bytes())
    require(returned == {**persisted, "supervisor_returncode": 0,
                         "receipt_sha256": records["OWNER.json"]["sha256"]},
            "actual persisted/returned owner relation differs")
    require(request["command"] == argv and request["cwd"] == str(cwd)
            and request["env"] == env and request["parent_pid"] == os.getpid()
            and request["qualification_seconds"] == 180 and request["cleanup_seconds"] == 3
            and request["deadline_ns"] - request["started_ns"] == 180_000_000_000
            and request["implementation_sha256"] == OWNER_SHA
            and persisted["request_sha256"] == records["OWNER.json.request.json"]["sha256"],
            "actual complete owner request differs")
    cleanup = persisted["cleanup"]
    require(persisted["schema"] == module.SCHEMA and persisted["status"] == "OWNED_PROCESS_COMPLETED"
            and persisted["returncode"] == 0 and persisted["exit_observed_before_deadline"] is True
            and persisted["timed_out"] is False and persisted["subreaper_enabled"] is True
            and not persisted["interrupted_signals"] and not persisted["event_overflow"]
            and cleanup["complete"] is True and cleanup["observed_echild"] is True
            and cleanup["leader_reaped"] is True and cleanup["deadline_exceeded"] is False
            and cleanup["remaining_direct_children"] == [] and cleanup["errors"] == []
            and cleanup["elapsed_ns"] <= 3_000_000_000, "original owner did not close successfully")
    exits = [event for event in persisted["events"] if event["kind"] == "qualification_exit_observed"]
    require(len(exits) == 1 and exits[0]["monotonic_ns"] < request["deadline_ns"],
            "actual child exit was not observed before the original deadline")
    require(records["OWNER.json.stdout.log"]["bytes"] == records["OWNER.json.stderr.log"]["bytes"] == 0,
            "owner control streams differ")
    return {"label": label, "files": records, "qualification_pid": persisted["qualification_pid"],
            "supervisor_pid": persisted["supervisor_pid"], "request": request,
            "status": persisted["status"]}


def emit_record(path):
    raw = path.read_bytes()
    header = {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    require(len(raw) <= 8 << 20, "console original bound exceeded")
    print("COLAB_ORIGINAL_BEGIN " + json.dumps(header, sort_keys=True), flush=True)
    encoded = base64.b64encode(raw).decode()
    for offset in range(0, len(encoded), 4096):
        print("COLAB_ORIGINAL_CHUNK %d %s" % (offset, encoded[offset:offset + 4096]), flush=True)
    print("COLAB_ORIGINAL_END", flush=True)


def main(args):
    started = time.monotonic_ns()
    deadline = started + WHOLE_SECONDS * 1_000_000_000
    output, work, source = args.output.absolute(), args.work.absolute(), args.source_root.resolve()
    make_dir(output)
    make_dir(work)
    home, tmp = work / "home", work / "tmp"
    make_dir(home)
    make_dir(tmp)
    report = {"schema": SCHEMA, "status": "FAIL", "started_ns": started,
              "whole_seconds": WHOLE_SECONDS, "closure": [], "stages": [], **SCOPE}
    before = tools_before = base_before = owner_row = None
    controls = {}
    plan = None
    try:
        plan_row, plan_raw = read_file(args.plan.resolve(), deadline, True)
        plan = json.loads(plan_raw)
        require(plan["schema"] == SCHEMA + ".plan" and plan["ready"] is True,
                "explicit ready component plan required")
        report["plan"] = plan_row
        for path in (args.plan.resolve(), Path(__file__).resolve(), Path(sys.executable).resolve(),
                     Path("/usr/bin/git").resolve(), Path("/usr/bin/python3").resolve()):
            controls[str(path)], _ = read_file(path, deadline)
        save(output / "CONTROLS_BEFORE.json", wire(controls))
        before, bodies = capture_source(source, plan, deadline)
        save(output / "SOURCE_BEFORE.json", wire(before))
        copies = output / "source"
        make_dir(copies)
        for name, raw in bodies.items():
            save(copies / name, raw)
        test_ids = []
        for name, raw in bodies.items():
            if name.startswith("test_") and name.endswith(".py"):
                for node in ast.parse(raw, filename=name).body:
                    if isinstance(node, ast.ClassDef):
                        test_ids.extend(name[:-3] + "." + node.name + "." + method.name
                            for method in node.body if isinstance(method, ast.FunctionDef)
                            and method.name.startswith("test_"))
        require(sorted(test_ids) == plan["test_ids"] and len(test_ids) == 91, "original 91-method closure differs")
        package = source / "tools" / "cloud-compute" / "colab"
        owner, owner_row = load_owner(args.owner.resolve(), deadline)
        report["owner_implementation"] = owner_row
        env = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
            "HOME": str(home), "TMPDIR": str(tmp), "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
            "PIP_CONFIG_FILE": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        prep_output = output / "sdk-preparation"
        make_dir(prep_output)
        prep_input = {"work": str(work), "output": str(prep_output), "package": str(package),
                      "environment": env, "owner_request": str(output / "01-sdk-preparation" / "OWNER.json.request.json")}
        prep_raw = wire(prep_input)
        save(output / "SDK_INPUT.json", prep_raw)
        report["stages"].append(owner_gate(owner, "01-sdk-preparation",
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--prepare-sdk",
             str(output / "SDK_INPUT.json"), "--input-sha256", hashlib.sha256(prep_raw).hexdigest()],
            work, env, output, deadline))
        private_python = work / "venv" / "bin" / "python"
        tools_before = tree_snapshot(work / "venv", deadline)
        base_before = tree_snapshot(Path(sys.base_prefix).resolve(), deadline)
        save(output / "SDK_ENVIRONMENT_BEFORE.json", wire(tools_before))
        save(output / "PYTHON_PREFIX_BEFORE.json", wire(base_before))
        report["python_executable"], _ = read_file(private_python.resolve(), deadline)
        report["system_fixture_python"], _ = read_file(Path("/usr/bin/python3").resolve(), deadline)
        tests_env = {**env, "PATH": str(private_python.parent) + ":/usr/bin:/bin"}
        report["stages"].append(owner_gate(owner, "02-original-offline91",
            [str(private_python), "-B", "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py", "-v"],
            package, tests_env, output, deadline))
        test_raw = (output / "02-original-offline91" / "stderr.log").read_text()
        observed = re.findall(r"^test_[^\n]+ \(([^()]+)\) \.\.\. ok$", test_raw, re.M)
        require(sorted(observed) == plan["test_ids"]
                and len(re.findall(r"^Ran 91 tests in [^\n]+$", test_raw, re.M)) == 1
                and re.search(r"\nOK\s*$", test_raw) is not None,
                "original 91 tests did not all complete with zero skips/errors/failures")
        report["offline_tests"] = {"discovered": sorted(test_ids), "completed": sorted(observed),
                                  "errors": 0, "failures": 0, "skips": 0}
        sdk_report = output / "SDK_CONTROLS.json"
        report["stages"].append(owner_gate(owner, "03-original-pinned-sdk12",
            [str(private_python), "-I", "-B", str(package / "qualify_fixed_kernel_sdk.py"),
             str(package / "fixed_kernel_connection.py"), str(sdk_report)],
            package, tests_env, output, deadline))
        sdk_raw = sdk_report.read_bytes()
        require(sdk_raw == (output / "03-original-pinned-sdk12" / "stdout.log").read_bytes(),
                "complete original SDK report/stdout relation differs")
        sdk = json.loads(sdk_raw)
        require(sdk["schema"] == "hepta-fixed-kernel-pinned-sdk-test-v2" and sdk["passed"] is True
                and [item["case"] for item in sdk["cases"]] == plan["sdk_cases"]
                and len(sdk["cases"]) == 12 and all(item["passed"] is True for item in sdk["cases"])
                and sdk["real_network_requests"] == sdk["science_dispatch_calls"] == 0
                and sdk["model_loads"] == sdk["model_forwards"] == 0
                and sdk["live_provider_compatibility_verified"] is False
                and sdk["production_release_modified"] is False,
                "original 12 SDK controls did not establish their complete fixture scope")
        require({item["name"]: item["sha256"] for item in sdk["reviewed_sdk_sources"]}
                == plan["sdk_sources"], "original pinned SDK full-source identities differ")
        require(sdk["helper_sha256"] == plan["files"]["fixed_kernel_connection.py"]["sha256"]
                and sdk["provider_sha256"] == plan["files"]["hepta_colab.py"]["sha256"],
                "SDK controls used another provider/helper source")
        report["sdk_controls"], _ = read_file(sdk_report, deadline)
        report["status"] = "PASS_ORIGINAL_COLAB91_AND_PINNED_SDK12"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        save(output / "FAILURE_TRACEBACK.txt", traceback.format_exc().encode())
    finally:
        if before is not None:
            try:
                after, _ = capture_source(source, plan, deadline)
                save(output / "SOURCE_AFTER.json", wire(after))
                require(after == before, "complete source/Git closure changed")
            except BaseException as error:
                report["closure"].append("source: " + repr(error))
        for label, root, snapshot in (
                ("SDK_ENVIRONMENT", work / "venv", tools_before),
                ("PYTHON_PREFIX", Path(sys.base_prefix).resolve(), base_before)):
            if snapshot is not None:
                try:
                    after = tree_snapshot(root, deadline)
                    save(output / (label + "_AFTER.json"), wire(after))
                    require(after == snapshot, label + " complete tool domain changed")
                except BaseException as error:
                    report["closure"].append(label + ": " + repr(error))
        if owner_row is not None:
            try:
                after, _ = read_file(args.owner.resolve(), deadline)
                require(after == owner_row, "original owner implementation changed")
            except BaseException as error:
                report["closure"].append("owner: " + repr(error))
        if controls:
            try:
                controls_after = {name: read_file(Path(name), deadline)[0] for name in controls}
                save(output / "CONTROLS_AFTER.json", wire(controls_after))
                require(controls_after == controls, "complete control file custody changed")
            except BaseException as error:
                report["closure"].append("controls: " + repr(error))
        for path in sorted(output.rglob("*")):
            if path.is_file() and ("OWNER.json" in path.name or path.name in
                    ("REPORT.json", "RETURNED.json", "REQUEST.json", "RESULT.json", "PREPARATION.json",
                     "SDK_CONTROLS.json", "FAILURE_TRACEBACK.txt", "stdout.log", "stderr.log")):
                emit_record(path)
        report["elapsed_ns"] = time.monotonic_ns() - started
        if report["closure"] or report["elapsed_ns"] >= WHOLE_SECONDS * 1_000_000_000:
            report["status"] = "FAIL"
        report_ref = save(output / "REPORT.json", wire(report))
        emit_record(output / "REPORT.json")
        completed_before_deadline = time.monotonic_ns() < deadline
        terminal_status = report["status"] if completed_before_deadline else "FAIL"
        print("COLAB_TERMINAL " + json.dumps({"status": terminal_status, "report": report_ref,
              "elapsed_ns": time.monotonic_ns() - started,
              "completed_before_deadline": completed_before_deadline, **SCOPE}, sort_keys=True), flush=True)
    return 0 if terminal_status == "PASS_ORIGINAL_COLAB91_AND_PINNED_SDK12" and time.monotonic_ns() < deadline else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--owner", type=Path)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--prepare-sdk", type=Path)
    parser.add_argument("--input-sha256")
    arguments = parser.parse_args()
    if arguments.prepare_sdk is not None:
        raise SystemExit(prepare_sdk(arguments.prepare_sdk, arguments.input_sha256))
    require(all(value is not None for value in (arguments.plan, arguments.owner,
            arguments.source_root, arguments.output, arguments.work)), "explicit complete component paths required")
    raise SystemExit(main(arguments))
