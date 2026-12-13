#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Licensed under the Apache License, Version 2.0.
"""One exact published-root parity CLI observation, with original streams retained."""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import time
import traceback

PRODUCT = {
    "commit": "b5afc92f1fe5ac4168f9db61baadc730791b4341",
    "tree": "46cca9c8d36c5464f3c215f4ebd8081786c8c732",
    "parent": "93269cf7e158d4dd51125c3cee5929af6e3d32d7",
    "files": 5365,
    "source_bytes": 163747206,
}
SOURCE_MAP = {
    "bytes": 1490337,
    "sha256": "6aa2d0f594a0a80fdfe20564d8c92f1465cd0fa07da7640bc79e7d6cee39b5bb",
    "git_blob": "322549fab4b9d15fa75c62cb142197699e9855de",
}
BRANCH = "audit/runtime-real-parity-cli-a6095"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
SCRIPT = "scripts/rea_compatibility_ledger.py"
ARGS = ["-B", SCRIPT, "check-mapping", "--require-parity"]
ABSENT_INDEX = "docs/rea-native/compatibility/REA_6_8_0_QUALIFICATIONS.json"
BUDGET = {
    "new_supervisor_seconds": 120,
    "original_command_seconds": 60,
    "original_cleanup_seconds": 3,
    "final_identity_reserve_seconds": 15,
    "external_backstop_seconds": 123,
}
START = time.monotonic()
DEADLINE = START + BUDGET["new_supervisor_seconds"]
CLEANUP_END = DEADLINE + BUDGET["original_cleanup_seconds"]
COMMANDS = []
REPORT = {
    "schema": "hepta.audit.runtime-real-parity-cli-result.v1",
    "status": "STARTED",
    "scope": "One actual published-root --require-parity CLI; expected refusal is not parity qualification",
    "product": PRODUCT,
    "source_map": SOURCE_MAP,
    "budget": BUDGET,
    "commands": COMMANDS,
    "source136_execution": False,
    "qualification_commands_started": 0,
    "new_Cargo_native_MCP_solver_execution": False,
    "cleanup_claim": "Owned subprocess process-group cleanup only; no subreaper or whole-machine descendant claim",
}
CONTROL = None
ROOT = None
TASK = None
EVIDENCE = None
GIT_ENV = None


def require(value, message):
    if not value:
        raise RuntimeError(message)


def remaining(until=DEADLINE):
    value = until - time.monotonic()
    require(value > 0, "absolute supervisor deadline exhausted")
    return value


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON member: " + key)
        result[key] = value
    return result


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
        parse_constant=lambda value: (_ for _ in ()).throw(RuntimeError("non-finite JSON: " + value)))


def reference(path, raw):
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw), "git_blob": git_blob(raw)}


def checked_file(path, maximum=16 * 1024 * 1024, *, owned=True, until=DEADLINE):
    path = Path(path)
    remaining(until)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum,
            "regular bounded file required: " + str(path))
        if owned:
            require(before.st_uid == os.getuid() and before.st_nlink == 1
                and not before.st_mode & 0o022, "private/source file custody mismatch: " + str(path))
        data = bytearray()
        while True:
            remaining(until)
            part = os.read(fd, min(1024 * 1024, maximum + 1 - len(data)))
            if not part:
                break
            data.extend(part)
            require(len(data) <= maximum, "file exceeds read limit: " + str(path))
        fields = ("st_dev", "st_ino", "st_uid", "st_nlink", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        after = os.fstat(fd)
        current = path.lstat()
        require(tuple(getattr(before, key) for key in fields)
            == tuple(getattr(after, key) for key in fields)
            == tuple(getattr(current, key) for key in fields),
            "file changed during same-FD observation: " + str(path))
        require(len(data) == before.st_size, "short file observation: " + str(path))
        return bytes(data)
    finally:
        os.close(fd)


def record_raw(path, raw, *, until=DEADLINE):
    remaining(until)
    with Path(path).open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(checked_file(path, max(16 * 1024 * 1024, len(raw)), until=until) == raw,
        "create-only evidence readback differs")
    return reference(path, raw)


def record(path, value, *, until=DEADLINE):
    return record_raw(path, wire(value), until=until)


def tool_identity(invocation):
    invocation = Path(invocation).absolute()
    resolved = invocation.resolve(strict=True)
    raw = checked_file(resolved, 64 * 1024 * 1024, owned=False)
    return {"invocation": str(invocation), "resolved": str(resolved),
        "bytes": len(raw), "sha256": sha(raw), "mode": stat.S_IMODE(resolved.stat().st_mode)}


def stop_owned_group(proc, until, row):
    if proc is None:
        row["cleanup"] = {"created_process": False}
        return
    cleanup = {"created_process": True, "pid": proc.pid, "deadline_monotonic": until}
    row["cleanup"] = cleanup
    try:
        os.killpg(proc.pid, signal.SIGKILL)
        cleanup["killpg_sent"] = True
    except ProcessLookupError:
        cleanup["killpg_sent"] = False
    except BaseException as exc:
        cleanup["killpg_error"] = type(exc).__name__ + ": " + str(exc)
    try:
        if proc.poll() is None:
            proc.wait(timeout=remaining(until))
        cleanup["direct_child_returncode"] = proc.returncode
        require(proc.returncode is not None, "owned direct child was not reaped")
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            cleanup["owned_group_absent"] = True
        else:
            cleanup["owned_group_absent"] = False
            raise RuntimeError("owned process group still exists after cleanup")
        remaining(until)
        cleanup["complete"] = True
    except BaseException as exc:
        cleanup["complete"] = False
        cleanup["error"] = type(exc).__name__ + ": " + str(exc)


def run(label, argv, cwd, *, cap=10, expected=0, reserve=0, full_cap_required=False):
    require(re.fullmatch(r"[a-z0-9-]+", label) is not None, "invalid fixed command label")
    require(Path(argv[0]).is_absolute(), "absolute executable invocation required")
    available = remaining() - reserve
    require(available > 0 and (not full_cap_required or available >= cap + 3),
        "insufficient remaining budget before process creation")
    start = time.monotonic()
    command_deadline = start + cap if full_cap_required else min(DEADLINE - reserve, start + cap)
    require(command_deadline > start, "no command allowance before process creation")
    out_path = EVIDENCE / (label + ".stdout")
    err_path = EVIDENCE / (label + ".stderr")
    row = {"label": label, "argv": [str(x) for x in argv], "cwd": str(cwd),
        "expected_exit": expected, "cap_seconds": cap, "start_monotonic": start,
        "deadline_monotonic": command_deadline, "status": "STARTED",
        "stdout_path": str(out_path), "stderr_path": str(err_path)}
    COMMANDS.append(row)
    proc = None
    failure = None
    out = None
    err = None
    try:
        out = out_path.open("xb")
        err = err_path.open("xb")
        os.fchmod(out.fileno(), 0o600)
        os.fchmod(err.fileno(), 0o600)
        # Compute the usable interval before Popen; any later exception retains and cleans this same child.
        remaining(command_deadline)
        proc = subprocess.Popen(row["argv"], cwd=cwd, env=GIT_ENV, stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, start_new_session=True)
        row["pid"] = proc.pid
        if label == "actual-require-parity-cli":
            REPORT["qualification_commands_started"] += 1
            REPORT["actual_cli"] = row
        proc.wait(timeout=remaining(command_deadline))
        row["returncode"] = proc.returncode
        row["observed_exit_monotonic"] = time.monotonic()
        require(row["observed_exit_monotonic"] < command_deadline,
            "actual command completion exceeded its original deadline")
        require(proc.returncode == expected, "unexpected original exit: " + str(proc.returncode))
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            row["owned_group_absent_after_exit"] = True
        else:
            raise RuntimeError("command left an owned process group after direct child exit")
        row["status"] = "EXPECTED_EXIT_OBSERVED"
    except BaseException as exc:
        failure = exc
        row["status"] = "FAIL"
        row["error"] = type(exc).__name__ + ": " + str(exc)
        row["returncode_at_failure"] = proc.poll() if proc is not None else None
        cleanup_end = min(CLEANUP_END, command_deadline + 3, time.monotonic() + 3)
        stop_owned_group(proc, cleanup_end, row)
    finally:
        for stream, key in ((out, "stdout"), (err, "stderr")):
            if stream is not None:
                try:
                    stream.flush()
                    os.fsync(stream.fileno())
                except BaseException as exc:
                    row[key + "_flush_error"] = type(exc).__name__ + ": " + str(exc)
                    if failure is None:
                        failure = exc
                        row["status"] = "FAIL"
                finally:
                    try:
                        stream.close()
                    except BaseException as exc:
                        row[key + "_close_error"] = type(exc).__name__ + ": " + str(exc)
                        if failure is None:
                            failure = exc
                            row["status"] = "FAIL"
        row["elapsed_seconds"] = time.monotonic() - start
        for key, path in (("stdout", out_path), ("stderr", err_path)):
            try:
                raw = checked_file(path, until=CLEANUP_END if failure is not None else DEADLINE)
                row[key] = reference(path, raw)
            except BaseException as exc:
                row[key + "_preservation_error"] = type(exc).__name__ + ": " + str(exc)
                if failure is None:
                    failure = exc
                    row["status"] = "FAIL"
    if failure is not None:
        raise failure
    return checked_file(out_path), checked_file(err_path), row


def git(label, root, *args):
    return run(label, ["/usr/bin/git", "-C", str(root), *args], root)[0]


def metadata(label, root):
    git_dir = Path(git(label + "-git-dir", root, "rev-parse", "--absolute-git-dir").decode().strip())
    index = checked_file(git_dir / "index")
    return {
        "head": git(label + "-head", root, "rev-parse", "HEAD").decode().strip(),
        "tree": git(label + "-head-tree", root, "rev-parse", "HEAD^{tree}").decode().strip(),
        "parent": git(label + "-parent", root, "show", "-s", "--format=%P", "HEAD").decode().strip(),
        "raw_head": reference(git_dir / "HEAD", checked_file(git_dir / "HEAD")),
        "raw_index": reference(git_dir / "index", index),
    }


def tree_entries(label, root, tree):
    rows = {}
    raw = git(label, root, "ls-tree", "-rz", "--full-tree", tree)
    for line in raw.split(b"\0"):
        if not line:
            continue
        left, encoded = line.split(b"\t", 1)
        mode, kind, blob = left.decode("ascii").split()
        rel = encoded.decode("utf-8", "strict")
        path = PurePosixPath(rel)
        require(kind == "blob" and mode in {"100644", "100755"}
            and not path.is_absolute() and ".." not in path.parts and "\\" not in rel
            and rel == path.as_posix() and rel not in rows, "invalid or duplicate tree entry")
        rows[rel] = {"mode": mode, "git_blob": blob}
    return rows


def source_observation(label, expected):
    entries = tree_entries(label + "-tree", ROOT, PRODUCT["tree"])
    require(set(entries) == set(expected) and len(entries) == PRODUCT["files"],
        "published tree path set differs from frozen full map")
    result = {}
    for rel in sorted(expected):
        row = expected[rel]
        require(set(row) == {"mode", "bytes", "sha256", "git_blob"}
            and entries[rel] == {"mode": row["mode"], "git_blob": row["git_blob"]},
            "tree mode/blob differs from frozen full map: " + rel)
        path = ROOT / rel
        require(path.parent.resolve(strict=True).is_relative_to(ROOT), "source parent escapes checkout")
        raw = checked_file(path)
        st = path.lstat()
        require(bool(st.st_mode & 0o111) == (row["mode"] == "100755"), "working source mode differs")
        actual = {"mode": row["mode"], "bytes": len(raw), "sha256": sha(raw), "git_blob": git_blob(raw)}
        require(actual == row, "actual published source bytes differ: " + rel)
        result[rel] = actual
    require(sum(row["bytes"] for row in result.values()) == PRODUCT["source_bytes"], "source byte total changed")
    raw = wire(result)
    require(len(raw) == SOURCE_MAP["bytes"] and sha(raw) == SOURCE_MAP["sha256"]
        and git_blob(raw) == SOURCE_MAP["git_blob"], "reproduced full map original bytes differ")
    return record_raw(EVIDENCE / (label + ".json"), raw)


def controller_observation(label):
    rows = tree_entries(label + "-tree", CONTROL, "HEAD")
    manifest_raw = checked_file(CONTROL / "audit-controller/manifest.json")
    manifest = parse(manifest_raw)
    require(manifest["schema"] == "hepta.audit.runtime-real-parity-cli-manifest.v1"
        and manifest["controller_parent"] == PRODUCT["commit"], "controller manifest identity mismatch")
    require(set(rows) == set(manifest["files"]) | {"audit-controller/manifest.json"},
        "controller path set is not the reviewed small controller")
    identities = {}
    for rel, row in rows.items():
        raw = checked_file(CONTROL / rel)
        require(row["mode"] == "100644" and git_blob(raw) == row["git_blob"],
            "controller working bytes do not match immutable Git object: " + rel)
        current = {"mode": "100644", "bytes": len(raw), "sha256": sha(raw), "git_blob": git_blob(raw)}
        if rel != "audit-controller/manifest.json":
            require(current == manifest["files"][rel], "controller manifest content mismatch: " + rel)
        identities[rel] = current
        if label == "controller-before":
            target = TASK / "inputs" / rel
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            record_raw(target, raw)
    require(not git(label + "-status", CONTROL, "status", "--porcelain=v1", "--untracked-files=all", "-z"),
        "controller checkout is modified or contains untracked files")
    return identities


def deadline_signal(signum, frame):
    raise TimeoutError("new 120-second supervisor deadline or external termination")


def main():
    global CONTROL, ROOT, TASK, EVIDENCE, GIT_ENV
    require(len(sys.argv) == 1, "the frozen controller accepts no caller selectors")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.getuid() != 0,
        "ordinary Linux x86_64 hosted runner required")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0
        and sys.version_info[:2] == (3, 14), "isolated non-optimized Python 3.14 driver required")
    os.umask(0o022)
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    CONTROL = workspace / "controller"
    ROOT = workspace / "runtime-source"
    require(CONTROL.resolve(strict=True) == CONTROL and ROOT.resolve(strict=True) == ROOT,
        "separate ordinary product/controller checkout paths required")
    TASK = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "hia-runtime-real-parity-cli"
    TASK.mkdir(mode=0o700, exist_ok=False)
    (TASK / "tmp").mkdir(mode=0o700)
    (TASK / "inputs").mkdir(mode=0o700)
    EVIDENCE = TASK / "evidence"
    EVIDENCE.mkdir(mode=0o700)
    GIT_ENV = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(TASK / "tmp")}
    failure = None
    expected = None
    stdout = None
    stderr = None
    row = None
    try:
        require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY") == REPOSITORY
            and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
            and os.environ.get("GITHUB_RUN_ATTEMPT") == "1",
            "exact original hosted route/attempt required")
        for key in ("GIT_DIR", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_INDEX_FILE", "LD_PRELOAD", "PYTHONPATH", "PYTHONHOME"):
            require(not os.environ.get(key), "ambient source/Python override refused: " + key)
        require(re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")) is not None
            and re.fullmatch(r"[1-9][0-9]*", os.environ.get("GITHUB_RUN_ID", "")) is not None,
            "actual run and controller identities are missing")
        REPORT["same_run"] = {"repository": REPOSITORY, "run_id": int(os.environ["GITHUB_RUN_ID"]),
            "run_attempt": 1, "controller_commit": os.environ["GITHUB_SHA"], "branch": BRANCH}
        spec_raw = checked_file(CONTROL / "audit-controller/spec.json")
        spec = parse(spec_raw)
        require(spec["schema"] == "hepta.audit.runtime-real-parity-cli-spec.v1"
            and spec["enabled"] is True, "disabled draft cannot launch the parity CLI")
        require(spec["product"] == PRODUCT and spec["source_map"] == SOURCE_MAP
            and spec["controller_parent"] == PRODUCT["commit"] and spec["controller_branch"] == BRANCH
            and spec["command"] == ARGS and spec["expected_exit"] == 3 and spec["budget"] == BUDGET,
            "frozen narrow scope or budget changed")
        REPORT["spec"] = reference(CONTROL / "audit-controller/spec.json", spec_raw)
        REPORT["controller_before"] = metadata("controller-before", CONTROL)
        require(REPORT["controller_before"]["head"] == os.environ["GITHUB_SHA"]
            and REPORT["controller_before"]["parent"] == PRODUCT["commit"], "controller provenance mismatch")
        REPORT["controller_files_before"] = controller_observation("controller-before")
        REPORT["tools_before"] = {"python": tool_identity(sys.executable), "git": tool_identity("/usr/bin/git")}
        REPORT["actual_python_version"] = sys.version
        REPORT["product_before"] = metadata("product-before", ROOT)
        require({key: REPORT["product_before"][key] for key in ("head", "tree", "parent")}
            == {"head": PRODUCT["commit"], "tree": PRODUCT["tree"], "parent": PRODUCT["parent"]},
            "published product checkout identity mismatch")
        require(not git("product-status-before", ROOT, "status", "--porcelain=v1", "--untracked-files=all", "-z"),
            "product checkout must initially be clean")
        map_raw = checked_file(CONTROL / "frozen-inputs/candidate-source.json")
        require(reference("map", map_raw) == {"path": "map", **SOURCE_MAP}, "original full-source map changed")
        expected = parse(map_raw)
        REPORT["source_before"] = source_observation("source-before", expected)
        require(ABSENT_INDEX not in expected and not (ROOT / ABSENT_INDEX).exists()
            and not (ROOT / ABSENT_INDEX).is_symlink(), "unexpected optional qualification index")
        ledger = parse(checked_file(ROOT / "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"))
        expected_stdout = {"mapping_check": "PASS", "raw_reference_authenticity": "NOT_REVERIFIED",
            "parity_gate": "OPEN", **ledger["summary"]}
        require(expected_stdout["open_tools"] == 229 and expected_stdout["qualified_tools"] == 0
            and expected_stdout["published_tools"] == 229, "published OPEN scope changed")
        # This is the only qualification command. The 60-second allowance is not shortened.
        stdout, stderr, row = run("actual-require-parity-cli",
            [REPORT["tools_before"]["python"]["invocation"], *ARGS], ROOT,
            cap=60, expected=3, reserve=15, full_cap_required=True)
        REPORT["actual_cli"] = row
        require(not stderr, "original parity CLI emitted unexpected stderr")
        require(stdout.endswith(b"\n") and stdout.count(b"\n") == 1, "CLI did not return exactly one JSON line")
        value = parse(stdout)
        require(value == expected_stdout, "CLI output differs from the actual frozen ledger projection")
        REPORT["parsed_original_stdout"] = value
        require(REPORT["qualification_commands_started"] == 1, "qualification command count changed")
        REPORT["qualification_commands_executed"] = 1
    except BaseException as exc:
        failure = exc
        REPORT["first_error"] = type(exc).__name__ + ": " + str(exc)
        REPORT["traceback"] = traceback.format_exc()
    finally:
        checks = []
        def final_check(label, function):
            nonlocal failure
            try:
                remaining()
                function()
                checks.append({"check": label, "status": "PASS"})
            except BaseException as exc:
                checks.append({"check": label, "status": "FAIL", "error": type(exc).__name__ + ": " + str(exc)})
                if failure is None:
                    failure = exc
                    REPORT["first_error"] = checks[-1]["error"]
        if expected is not None and "source_before" in REPORT:
            def check_source():
                REPORT["source_after"] = source_observation("source-after", expected)
                require(REPORT["source_after"]["bytes"] == REPORT["source_before"]["bytes"]
                    and REPORT["source_after"]["sha256"] == REPORT["source_before"]["sha256"]
                    and REPORT["source_after"]["git_blob"] == REPORT["source_before"]["git_blob"],
                    "full source authority changed")
                require(not (ROOT / ABSENT_INDEX).exists() and not (ROOT / ABSENT_INDEX).is_symlink(),
                    "unexpected optional qualification index after CLI")
            final_check("all-5365-source-bytes-and-modes", check_source)
        if "product_before" in REPORT:
            def check_product():
                REPORT["product_after"] = metadata("product-after", ROOT)
                require(REPORT["product_after"] == REPORT["product_before"], "product HEAD/index changed")
                require(not git("product-status-after", ROOT, "status", "--porcelain=v1", "--untracked-files=all", "-z"),
                    "product checkout changed or acquired untracked files")
            final_check("product-head-index-status", check_product)
        if "controller_files_before" in REPORT:
            def check_controller():
                REPORT["controller_files_after"] = controller_observation("controller-after")
                REPORT["controller_after"] = metadata("controller-after", CONTROL)
                require(REPORT["controller_files_after"] == REPORT["controller_files_before"]
                    and REPORT["controller_after"] == REPORT["controller_before"],
                    "controller methods or HEAD/index changed")
            final_check("controller-inputs-head-index", check_controller)
        if "tools_before" in REPORT:
            def check_tools():
                REPORT["tools_after"] = {key: tool_identity(value["invocation"])
                    for key, value in REPORT["tools_before"].items()}
                require(REPORT["tools_after"] == REPORT["tools_before"], "tool bytes changed")
            final_check("actual-python-and-git", check_tools)
        REPORT["final_checks"] = checks
        REPORT["elapsed_seconds"] = time.monotonic() - START
        REPORT["status"] = "EXPECTED_EXIT3_WITH_PARITY_OPEN" if failure is None else "FAIL"
        REPORT["parity_qualified"] = False
        REPORT["final_acceptance_requires"] = [
            "Original run/job and execution step success for this exact controller commit",
            "Complete terminal record within 120 seconds and unchanged summary/raw-stream hashes",
            "Exactly one CLI invocation, original returncode 3, 229 OPEN / 0 qualified / NOT_REVERIFIED",
            "Both full source maps and product/controller/tool before-after comparisons",
        ]
        if failure is not None:
            signal.setitimer(signal.ITIMER_REAL, 0)
        summary = record(EVIDENCE / "summary.json", REPORT, until=CLEANUP_END if failure is not None else DEADLINE)
        payload = {"status": REPORT["status"], "summary": summary, "same_run": REPORT.get("same_run"),
            "actual_exit": row["returncode"] if row is not None else None,
            "parity_qualified": False, "first_error": REPORT.get("first_error")}
        if stdout is not None:
            payload["original_stdout"] = {**row["stdout"], "base64": base64.b64encode(stdout).decode("ascii")}
            payload["original_stderr"] = {**row["stderr"], "base64": base64.b64encode(stderr).decode("ascii")}
        print("HIA_REAL_PARITY_CLI_RESULT " + json.dumps(payload, sort_keys=True, allow_nan=False), flush=True)
        if failure is None:
            remaining()
            terminal = {"status": "PASS", "scope": "Expected published-root parity refusal only",
                "elapsed_seconds": time.monotonic() - START, "summary": summary,
                "actual_exit": 3, "open_tools": 229, "qualified_tools": 0,
                "raw_reference_authenticity": "NOT_REVERIFIED"}
            print("HIA_REAL_PARITY_CLI_TERMINAL " + json.dumps(terminal, sort_keys=True, allow_nan=False), flush=True)
            remaining()
        else:
            print("HIA_REAL_PARITY_CLI_TERMINAL " + json.dumps({
                "status": "FAIL", "elapsed_seconds": time.monotonic() - START,
                "summary": summary, "first_error": REPORT.get("first_error")}, sort_keys=True), flush=True)
    return 0 if failure is None else 1


signal.signal(signal.SIGALRM, deadline_signal)
signal.signal(signal.SIGTERM, deadline_signal)
signal.setitimer(signal.ITIMER_REAL, max(0.001, DEADLINE - time.monotonic()))
try:
    raise SystemExit(main())
except Exception as exc:
    # A final publication/timeout error cannot turn any earlier receipt into outer success.
    print("HIA_REAL_PARITY_CLI_ERROR " + json.dumps({
        "status": "FAIL", "error": type(exc).__name__ + ": " + str(exc),
        "elapsed_seconds": time.monotonic() - START}, sort_keys=True), file=sys.stderr, flush=True)
    raise SystemExit(1)
