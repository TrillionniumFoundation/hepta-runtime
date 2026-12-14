"""Observe a hosted tool environment only; never qualify or run HIA code."""
from __future__ import annotations
import argparse
from hashlib import sha1, sha256
from importlib import metadata
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time

SCHEMA = "hepta.audit.resource-v2-gha-environment-policy.v1"
SOURCE_COMMIT = "96c2c0279c2390e3c3d67d52ac36b7d648a289d6"
SOURCE_TREE = "839cfc87b7d5bbc8f28bfb975df7167ac28e6626"
BRANCH = "refs/heads/qualification/hia-resource-v2-a6095"
RUNTIME_PARENT = "a79dc48109635937960245ea94a4e00dd1bc9b57"
LIMITS = {"observation_seconds": 120, "probe_seconds": 5, "cleanup_seconds": 3,
          "stream_bytes": 65536, "file_bytes": 67108864, "aggregate_file_bytes": 268435456,
          "package_metadata_bytes": 1048576, "result_bytes": 262144}
PROBES = {
    "git-version": ("git", ("--version",)),
    "ld-version": ("ld", ("--version",)),
    "readelf-version": ("readelf", ("--version",)),
    "objdump-version": ("objdump", ("--version",)),
    "cc-version": ("cc", ("--version",)),
    "cc-machine": ("cc", ("-dumpmachine",)),
    "cc-libc": ("cc", ("-print-file-name=libc.so.6",)),
    "cc-crt1": ("cc", ("-print-file-name=crt1.o",)),
    "controller-head": ("git", ("-c", "core.fsmonitor=false", "-C", "@CONTROLLER@", "rev-parse", "HEAD")),
    "controller-parent": ("git", ("-c", "core.fsmonitor=false", "-C", "@CONTROLLER@", "rev-list", "--parents", "-n", "1", "HEAD")),
    "product-head": ("git", ("-c", "core.fsmonitor=false", "-C", "@PRODUCT@", "rev-parse", "HEAD")),
    "product-tree": ("git", ("-c", "core.fsmonitor=false", "-C", "@PRODUCT@", "rev-parse", "HEAD^{tree}")),
    "product-clean": ("git", ("-c", "core.fsmonitor=false", "-C", "@PRODUCT@", "status", "--porcelain=v1", "--untracked-files=all")),
    "product-head-after": ("git", ("-c", "core.fsmonitor=false", "-C", "@PRODUCT@", "rev-parse", "HEAD")),
    "product-tree-after": ("git", ("-c", "core.fsmonitor=false", "-C", "@PRODUCT@", "rev-parse", "HEAD^{tree}")),
    "product-clean-after": ("git", ("-c", "core.fsmonitor=false", "-C", "@PRODUCT@", "status", "--porcelain=v1", "--untracked-files=all")),
}
PACKAGES = ("jsonschema", "attrs", "jsonschema-specifications", "referencing", "rpds-py")
HEADERS = ("/usr/include/stdio.h", "/usr/include/stdlib.h")
POLICY = {"schema": SCHEMA, "enabled": False, "qualification_enabled": False,
          "source_commit": SOURCE_COMMIT, "source_tree": SOURCE_TREE, "branch": BRANCH,
          "python_version": "3.14.10", "jsonschema_version": "4.26.0",
          "limits": LIMITS, "approved_environment": None}
ENV_KEYS = {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE"}

class Hold(RuntimeError):
    pass

class FileObservationError(ValueError):
    def __init__(self, message, observation):
        super().__init__(message)
        self.observation = observation

def wire(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
            "git_blob": sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def identity(value):
    return tuple(getattr(value, "st_" + key) for key in
                 ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns"))

def check_time(deadline):
    if time.monotonic() >= deadline:
        raise Hold("environment observation deadline exceeded")

def observe_file(requested, maximum, *, capture=False, executable=False):
    requested = Path(requested)
    if not requested.is_absolute():
        raise ValueError("absolute observed file required")
    canonical = requested.resolve(strict=True)
    named = requested.lstat()
    fd = os.open(canonical, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        reasons = []
        if not stat.S_ISREG(before.st_mode):
            reasons.append("not_regular")
        if before.st_nlink != 1:
            reasons.append("not_single_link")
        if before.st_uid not in (0, os.geteuid()):
            reasons.append("unexpected_owner")
        if before.st_mode & 0o022:
            reasons.append("group_or_other_writable")
        if not 0 <= before.st_size <= maximum:
            reasons.append("extent_outside_bound")
        if executable and not before.st_mode & 0o111:
            reasons.append("not_executable")
        if reasons:
            raise FileObservationError("observed file refused by unchanged custody/extent guard",
                {"requested_path": str(requested), "canonical_path": str(canonical),
                 "mode": stat.S_IMODE(before.st_mode), "file_type": stat.S_IFMT(before.st_mode),
                 "nlink": before.st_nlink, "uid": before.st_uid, "gid": before.st_gid,
                 "bytes": before.st_size, "maximum_bytes": maximum, "failed_conditions": reasons,
                 "identity_accepted": False, "file_body_read": False, "accepted_sha256": None})
        digest, chunks, length = sha256(), [], 0
        while True:
            part = os.read(fd, min(65536, maximum + 1 - length))
            if not part:
                break
            length += len(part)
            if length > maximum:
                raise ValueError("file observation exceeded fixed bound")
            digest.update(part)
            if capture:
                chunks.append(part)
        after = os.fstat(fd)
        if (identity(before) != identity(after) or length != after.st_size
                or identity(canonical.stat(follow_symlinks=False)) != identity(after)
                or requested.resolve(strict=True) != canonical
                or identity(requested.lstat()) != identity(named)):
            raise ValueError("observed named or open file changed")
        record = {"requested_path": str(requested), "canonical_path": str(canonical),
                  "requested_is_symlink": stat.S_ISLNK(named.st_mode),
                  "bytes": length, "sha256": digest.hexdigest(), "mode": stat.S_IMODE(after.st_mode),
                  "uid": after.st_uid, "gid": after.st_gid, "nlink": after.st_nlink,
                  "stable_named_and_same_fd": True}
        return record, b"".join(chunks) if capture else None
    finally:
        os.close(fd)

def write_new(path, raw):
    if len(raw) > LIMITS["result_bytes"]:
        raise ValueError("environment record exceeds fixed bound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        at = 0
        while at < len(raw):
            count = os.write(fd, raw[at:])
            if count <= 0:
                raise OSError("short evidence write")
            at += count
        os.fsync(fd)
    finally:
        os.close(fd)

def finish(path, value, deadline):
    check_time(deadline)
    raw = wire(value)
    write_new(path, raw)
    check_time(deadline)
    print(json.dumps({"status": value["status"], "result": pin(raw),
                      "qualification": False, "approved_environment": None}, sort_keys=True), flush=True)
    check_time(deadline)

def require_policy(policy, *, execution=True):
    if (type(policy) is not dict or policy.get("schema") != SCHEMA
            or policy.get("source_commit") != SOURCE_COMMIT or policy.get("source_tree") != SOURCE_TREE
            or policy.get("branch") != BRANCH or policy.get("limits") != LIMITS
            or any(type(x) is not int for x in policy["limits"].values())
            or policy.get("python_version") != "3.14.10"
            or policy.get("jsonschema_version") != "4.26.0"
            or policy.get("approved_environment") is not None
            or policy.get("qualification_enabled") is not False
            or type(policy.get("enabled")) is not bool):
        raise ValueError("fixed environment-only policy differs")
    if execution and policy["enabled"] is not True:
        raise Hold("environment observation is disabled")

def clean_environment(home, temporary):
    # Construct a new mapping. Never inherit token, SSH, Python or compiler overrides.
    for path in (home, temporary):
        if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
            raise ValueError("private canonical environment directory required")
        info = path.stat(follow_symlinks=False)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("private environment directory custody differs")
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(temporary),
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}

def probe_argv(label, tools, controller, product):
    if label not in PROBES:
        raise ValueError("only fixed environment query commands are permitted")
    name, arguments = PROBES[label]
    if name == "git":
        arguments = ("--no-optional-locks", *arguments)
    paths = {"@CONTROLLER@": str(controller), "@PRODUCT@": str(product)}
    return [tools[name]["canonical_path"], *(paths.get(value, value) for value in arguments)]

def group_absent(pgid):
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    return False

def leader_terminal_without_reap(process):
    if process.returncode is not None:
        raise Hold("query leader was already reaped; group identity is no longer held")
    try:
        observed = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError as exc:
        raise Hold("query leader is no longer an owned unreaped child") from exc
    if observed is not None and observed.si_pid != process.pid:
        raise Hold("query wait observation belongs to another child")
    return observed is not None

def query_finished_on_time(process, deadline):
    while True:
        terminal = leader_terminal_without_reap(process)
        now = time.monotonic()
        if now >= deadline:
            return False
        if terminal:
            return True
        time.sleep(min(0.02, deadline - now))

def stop_group(process):
    # This single-threaded owner keeps the leader unreaped until its last signal.
    # No real signal is sent using the numeric PGID after process.wait() reaps it.
    deadline = time.monotonic() + LIMITS["cleanup_seconds"]
    if process.returncode is not None:
        return False
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if time.monotonic() >= deadline:
            return False
        leader_terminal_without_reap(process)
        try:
            if os.getpgid(process.pid) != process.pid:
                return False
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return False
        if sig == signal.SIGTERM:
            grace = min(deadline, time.monotonic() + 0.3)
            while time.monotonic() < grace:
                time.sleep(min(0.02, max(0, grace - time.monotonic())))
    try:
        process.wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return False
    # Signal zero only observes absence. A reused group causes conservative HOLD.
    return time.monotonic() <= deadline and group_absent(process.pid)

def probe_limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMITS["stream_bytes"], LIMITS["stream_bytes"]))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def run_probe(label, tools, folder, environment, deadline, controller, product):
    command = probe_argv(label, tools, controller, product)
    if set(environment) != ENV_KEYS or environment["PATH"] != "/usr/bin:/bin":
        raise ValueError("probe environment allowlist differs")
    check_time(deadline)
    stdout_path, stderr_path = folder / (label + ".stdout"), folder / (label + ".stderr")
    started = time.monotonic()
    timed_out, cleanup, returncode = False, False, None
    with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
        process = subprocess.Popen(command, cwd=folder, env=environment,
            stdin=subprocess.DEVNULL, stdout=out, stderr=err, close_fds=True,
            start_new_session=True, preexec_fn=probe_limits)
        try:
            observation_end = min(deadline, started + LIMITS["probe_seconds"])
            timed_out = not query_finished_on_time(process, observation_end)
        finally:
            cleanup = stop_group(process)
            returncode = process.returncode
    stdout_info, stdout = observe_file(stdout_path, LIMITS["stream_bytes"], capture=True)
    stderr_info, stderr = observe_file(stderr_path, LIMITS["stream_bytes"], capture=True)
    record = {"label": label, "command": command, "returncode": returncode, "timed_out": timed_out,
              "elapsed_seconds": time.monotonic()-started, "process_group_absent": cleanup,
              "not_an_echild_owner_receipt": True,
              "stdout": pin(stdout), "stderr": pin(stderr),
              "complete_below_stream_cap": len(stdout) < LIMITS["stream_bytes"] and len(stderr) < LIMITS["stream_bytes"]}
    write_new(folder / (label + ".json"), wire(record))
    check_time(deadline)
    if returncode != 0 or timed_out or not cleanup or not record["complete_below_stream_cap"]:
        raise Hold("fixed environment query did not complete within its observation bounds: " + label)
    return record, stdout

def observed_path(raw, missing_name):
    text = raw.decode("utf-8", "strict").strip()
    if not text or "\n" in text or "\r" in text or "\0" in text or text == missing_name:
        raise Hold("compiler environment did not resolve the requested existing prerequisite")
    return Path(text).absolute()

def check_git_context(outputs, controller_sha, *, after=False):
    if not after:
        if outputs["controller-head"].decode("ascii").strip() != controller_sha:
            raise ValueError("actual controller HEAD differs from the original event")
        if outputs["controller-parent"].decode("ascii").strip().split() != [controller_sha, RUNTIME_PARENT]:
            raise ValueError("actual controller sole parent differs")
    suffix = "-after" if after else ""
    if (outputs["product-head"+suffix].decode("ascii").strip() != SOURCE_COMMIT
            or outputs["product-tree"+suffix].decode("ascii").strip() != SOURCE_TREE
            or outputs["product-clean"+suffix] != b""):
        raise ValueError("fixed product Git identity or clean state differs")

def observations_only(state):
    return {"schema": "hepta.audit.resource-v2-gha-environment-observation.v1",
            "status": "ENVIRONMENT_OBSERVED_REQUIRES_ROOT_FREEZE",
            "observed": state, "approved_environment": None,
            "runtime_observed_hashes_are_pretrusted": False, "qualification": False,
            "product_source_executed": False, "hia_compiler_or_image_loaded": False,
            "cold_or_target_executed": False, "generated_or_installed_product": False,
            "profile_or_account_modified": False,
            "context_arguments_are_not_original_actions_api_proof": True}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observer-sha256", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--temporary", type=Path, required=True)
    parser.add_argument("--product-source", type=Path, required=True)
    parser.add_argument("--controller-commit", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", type=int, required=True)
    parser.add_argument("--ref", required=True)
    args = parser.parse_args(argv)
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
        raise ValueError("isolated interpreter and disabled bytecode required")
    require_policy(POLICY)
    if (not re.fullmatch("[0-9a-f]{40}", args.controller_commit)
            or not re.fullmatch("[1-9][0-9]*", args.run_id) or args.run_attempt != 1 or args.ref != BRANCH):
        raise ValueError("one original fixed-branch observation context required")
    observer_info, observer_raw = observe_file(Path(__file__).resolve(), 131072, capture=True)
    if (re.fullmatch("[0-9a-f]{64}", args.observer_sha256) is None
            or sha256(observer_raw).hexdigest() != args.observer_sha256):
        raise ValueError("observer source differs from the reviewed workflow")
    controller = Path(__file__).resolve().parents[2]
    product = args.product_source.resolve(strict=True)
    if product != args.product_source or not product.is_dir() or product == controller:
        raise ValueError("separate canonical fixed product checkout required")
    folder = args.evidence.resolve(strict=True)
    if not folder.is_dir() or folder != args.evidence or folder.is_symlink():
        raise ValueError("existing canonical evidence directory required")
    info = folder.stat(follow_symlinks=False)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("private evidence directory custody differs")
    if controller in folder.parents or product in folder.parents:
        raise ValueError("evidence must be outside both source checkouts")
    environment = clean_environment(args.home, args.temporary)
    if dict(os.environ) != environment:
        raise ValueError("observer itself must enter through the exact clean environment")
    started, state = time.monotonic(), {}
    deadline = started + LIMITS["observation_seconds"]
    try:
        state["context"] = {"controller_commit": args.controller_commit, "run_id": args.run_id,
                            "run_attempt": args.run_attempt, "ref": args.ref}
        state["policy"] = pin(wire(POLICY))
        state["observer"] = pin(observer_raw)
        if (sys.implementation.name != "cpython" or ".".join(map(str,sys.version_info[:3])) != "3.14.10"
                or sys.platform != "linux" or platform.machine().lower() not in ("x86_64","amd64")
                or sys.byteorder != "little" or sys.maxsize != (1 << 63)-1):
            raise Hold("requested hosted interpreter/platform was not observed")
        python_before, _ = observe_file(Path(sys.executable), LIMITS["file_bytes"], executable=True)
        state["python"] = {"version": platform.python_version(), "implementation": sys.implementation.name,
                           "executable": python_before, "isolated": sys.flags.isolated,
                           "dont_write_bytecode": sys.dont_write_bytecode}
        state["platform"] = {"system": sys.platform, "machine": platform.machine(), "byteorder": sys.byteorder,
                             "pointer_bits": 64, "kernel_release": os.uname().release,
                             "glibc": os.confstr("CS_GNU_LIBC_VERSION")}
        os_info, os_raw = observe_file(Path("/etc/os-release"), 65536, capture=True)
        write_new(folder / "os-release.txt", os_raw)
        state["os_release"] = dict(os_info, retained=pin(os_raw))
        tools, watched, total = {}, [], python_before["bytes"]
        state["tools"] = tools
        for name in ("git", "ld", "readelf", "objdump", "cc"):
            state["observing_tool"] = name
            found = shutil.which(name, path="/usr/bin:/bin")
            if not found:
                raise Hold("required existing environment tool is missing: " + name)
            info, _ = observe_file(Path(found), min(LIMITS["file_bytes"], LIMITS["aggregate_file_bytes"]-total), executable=True)
            tools[name] = info; watched.append((Path(found), info, True))
            total += info["bytes"]
        del state["observing_tool"]
        state["queries"], outputs = {}, {}
        for label in (name for name in PROBES if not name.endswith("-after")):
            record, stdout = run_probe(label, tools, folder, environment, deadline, controller, product)
            state["queries"][label] = record; outputs[label] = stdout
        check_git_context(outputs, args.controller_commit)
        state["product_git_before"] = {"head": SOURCE_COMMIT, "tree": SOURCE_TREE, "clean": True,
                                       "full_source_map_verified": False, "product_imported": False}
        state["prerequisite_files"] = {}
        for name, query in (("libc.so.6", "cc-libc"), ("crt1.o", "cc-crt1")):
            path = observed_path(outputs[query], name)
            info, _ = observe_file(path, min(LIMITS["file_bytes"], LIMITS["aggregate_file_bytes"]-total))
            state["prerequisite_files"][name] = info
            watched.append((path, info, False)); total += info["bytes"]
        for name in HEADERS:
            path = Path(name)
            info, _ = observe_file(path, min(LIMITS["package_metadata_bytes"], LIMITS["aggregate_file_bytes"]-total))
            state["prerequisite_files"][name] = info
            watched.append((path, info, False)); total += info["bytes"]
        state["packages"] = {}
        for name in PACKAGES:
            dist = metadata.distribution(name)
            version = dist.version
            if name == "jsonschema" and version != "4.26.0":
                raise Hold("requested jsonschema version was not observed")
            selected = {}
            files = list(dist.files or ())
            if len(files) > 4096:
                raise Hold("distribution file inventory is outside the observation bound")
            for relative in files:
                if relative.name not in ("METADATA", "WHEEL", "RECORD") or not any(x.endswith(".dist-info") for x in relative.parts):
                    continue
                if relative.name in selected:
                    raise ValueError("ambiguous distribution metadata")
                path = Path(dist.locate_file(relative)).absolute()
                info, _ = observe_file(path, min(LIMITS["package_metadata_bytes"], LIMITS["aggregate_file_bytes"]-total))
                selected[relative.name] = info
                watched.append((path, info, False)); total += info["bytes"]
            if set(selected) != {"METADATA", "WHEEL", "RECORD"}:
                raise Hold("complete package metadata triplet not found")
            state["packages"][name] = {"version": version, "metadata": selected,
                                      "all_package_or_standard_library_bodies_hashed": False}
        if total > LIMITS["aggregate_file_bytes"]:
            raise Hold("aggregate identity observation exceeds fixed bound")
        state["observed_file_bytes"] = total
        check_time(deadline)
        python_after, _ = observe_file(Path(sys.executable), LIMITS["file_bytes"], executable=True)
        if python_before != python_after:
            raise Hold("interpreter identity changed during observation")
        for path, before, executable in watched:
            after, _ = observe_file(path, before["bytes"], executable=executable)
            if after != before:
                raise Hold("tool or prerequisite identity changed during observation")
        for label in (name for name in PROBES if name.endswith("-after")):
            record, stdout = run_probe(label, tools, folder, environment, deadline, controller, product)
            state["queries"][label] = record; outputs[label] = stdout
        check_git_context(outputs, args.controller_commit, after=True)
        state["product_git_after"] = dict(state["product_git_before"])
        if observe_file(Path(__file__).resolve(), 131072, capture=True)[1] != observer_raw:
            raise Hold("observation source/policy changed")
        state["source_and_tools_before_after_equal"] = True
        state["elapsed_seconds_before_final_write"] = time.monotonic()-started
        finish(folder / "environment-observation.json", observations_only(state), deadline)
    except BaseException as exc:
        failure = {"schema": "hepta.audit.resource-v2-gha-environment-failure.v1",
                   "status": "HOLD" if isinstance(exc, Hold) else "FAILED",
                   "exception_type": type(exc).__name__, "message": str(exc),
                   "observed_file_refusal": getattr(exc, "observation", None),
                   "observed_partial": state, "qualification": False,
                   "approved_environment": None, "automatic_retry": False,
                   "already_written_records_retained": True}
        write_new(folder / "environment-failure.json", wire(failure))
        raise


def source_controls():
    """Synthetic source/file controls only; never call an environment query."""
    import copy
    import io
    import tempfile
    import unittest
    from contextlib import redirect_stdout
    from unittest.mock import patch
    counts = {"named_library": 0, "current_process_handle": 0, "mmap": 0, "child": 0}
    def audit(event, args):
        if event == "ctypes.dlopen":
            key = "current_process_handle" if not args or args[0] is None else "named_library"
            counts[key] += 1
            raise AssertionError("Source controls cannot open a library handle")
        if event == "mmap.__new__":
            counts["mmap"] += 1
            raise AssertionError("Source controls cannot map an image")
        if event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty", "os.exec", "os.posix_spawn"):
            counts["child"] += 1
            raise AssertionError("Source controls cannot launch a process")
    sys.addaudithook(audit)

    class EnvironmentSourceTests(unittest.TestCase):
        def test_disabled_policy_stops_before_file_or_tool_observation(self):
            disabled = copy.deepcopy(POLICY); disabled["enabled"] = False
            with self.assertRaises(Hold):
                require_policy(disabled)
            require_policy(disabled, execution=False)
            with patch(__name__ + ".POLICY", disabled), \
                    patch(__name__ + ".observe_file", side_effect=AssertionError("must not read")):
                with self.assertRaises(Hold):
                    main(["--observer-sha256", "0"*64, "--evidence", "/unused-evidence",
                          "--home", "/unused-home", "--temporary", "/unused-temp",
                          "--product-source", "/unused-source", "--controller-commit", "1"*40,
                          "--run-id", "1", "--run-attempt", "1", "--ref", BRANCH])

        def test_fixed_source_version_bounds_and_no_approval_policy(self):
            for key, value in (("source_commit", "0"*40), ("source_tree", "0"*40),
                               ("python_version", "3.14.4"), ("jsonschema_version", "0"),
                               ("approved_environment", {"sha256": "0"*64}),
                               ("qualification_enabled", True)):
                changed = copy.deepcopy(POLICY); changed[key] = value
                with self.subTest(key=key), self.assertRaises(ValueError):
                    require_policy(changed, execution=False)
            for key in LIMITS:
                changed = copy.deepcopy(POLICY); changed["limits"][key] += 1
                with self.subTest(bound=key), self.assertRaises(ValueError):
                    require_policy(changed, execution=False)

        def test_clean_environment_does_not_inherit_tokens_or_overrides(self):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                home, scratch = root/"home", root/"tmp"
                home.mkdir(mode=0o700); scratch.mkdir(mode=0o700)
                with patch.dict(os.environ, {"GITHUB_TOKEN": "fictional-secret",
                                             "SSH_AUTH_SOCK": "/fictional/socket",
                                             "HEPTA_HIA_FAKE": "fictional",
                                             "PYTHONPATH": "/fictional", "CC": "/fictional"}, clear=True):
                    value = clean_environment(home, scratch)
                self.assertEqual(set(value), ENV_KEYS)
                self.assertNotIn("fictional", wire(value).decode())
                self.assertEqual(value["PATH"], "/usr/bin:/bin")
                home.chmod(0o755)
                with self.assertRaises(ValueError):
                    clean_environment(home, scratch)

        def test_unknown_probe_is_rejected_before_process_creation(self):
            tools = {"git": {"canonical_path": "/fictional/git"}}
            with patch.object(subprocess, "Popen", side_effect=AssertionError("must not spawn")):
                for label in ("run-source", "compile", "git --help", "../probe"):
                    with self.subTest(label=label), self.assertRaises(ValueError):
                        probe_argv(label, tools, Path("/controller"), Path("/product"))
            self.assertEqual(probe_argv("git-version", tools, Path("/controller"), Path("/product")),
                             ["/fictional/git", "--no-optional-locks", "--version"])
            for label in ("product-clean", "product-clean-after"):
                actual = probe_argv(label, tools, Path("/controller"), Path("/product"))
                self.assertEqual(actual[1], "--no-optional-locks")
                self.assertEqual(actual[-3:], ["status", "--porcelain=v1", "--untracked-files=all"])

        def test_probe_rejects_extra_environment_before_process_creation(self):
            tools = {"git": {"canonical_path": "/fictional/git"}}
            environment = {key: "" for key in ENV_KEYS}
            environment.update(PATH="/usr/bin:/bin", GITHUB_TOKEN="fictional")
            with patch.object(subprocess, "Popen", side_effect=AssertionError("must not spawn")) as opened:
                with self.assertRaises(ValueError):
                    run_probe("git-version", tools, Path("/unused"), environment, 10,
                              Path("/controller"), Path("/product"))
                opened.assert_not_called()

        def test_observed_digests_never_create_approved_execution_state(self):
            output = observations_only({"arbitrary_observed_sha256": "a"*64,
                                        "qualification": True, "approved_environment": {"fake": True}})
            self.assertIsNone(output["approved_environment"])
            self.assertIs(output["qualification"], False)
            self.assertIs(output["runtime_observed_hashes_are_pretrusted"], False)
            self.assertIs(output["hia_compiler_or_image_loaded"], False)

        def test_same_fd_plain_file_controls_refuse_extent_mode_and_alias(self):
            with tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary)/"plain.txt";path.write_bytes(b"text");path.chmod(0o600)
                info, raw = observe_file(path, 4, capture=True)
                self.assertEqual(raw, b"text")
                self.assertEqual(info["sha256"], sha256(raw).hexdigest())
                with self.assertRaises(ValueError):
                    observe_file(path, 3)
                path.chmod(0o666)
                with self.assertRaises(FileObservationError) as refused:
                    observe_file(path, 4)
                self.assertEqual(refused.exception.observation["mode"], 0o666)
                self.assertIn("group_or_other_writable", refused.exception.observation["failed_conditions"])
                self.assertIsNone(refused.exception.observation["accepted_sha256"])
                self.assertIs(refused.exception.observation["file_body_read"], False)
                path.chmod(0o600)
                os.link(path, path.with_name("same.txt"))
                with self.assertRaises(FileObservationError) as refused:
                    observe_file(path, 4)
                self.assertEqual(refused.exception.observation["nlink"], 2)
                self.assertEqual(refused.exception.observation["canonical_path"], str(path))
                self.assertIn("not_single_link", refused.exception.observation["failed_conditions"])

        def test_git_context_refuses_stale_source_dirty_state_and_other_parent(self):
            controller = "a"*40
            original = {"controller-head": (controller+"\n").encode(),
                        "controller-parent": (controller+" "+RUNTIME_PARENT+"\n").encode(),
                        "product-head": (SOURCE_COMMIT+"\n").encode(),
                        "product-tree": (SOURCE_TREE+"\n").encode(), "product-clean": b""}
            check_git_context(original, controller)
            for key, value in (("controller-parent", (controller+" "+"0"*40+"\n").encode()),
                               ("product-head", b"0"*40+b"\n"), ("product-tree", b"0"*40+b"\n"),
                               ("product-clean", b" M unexpected.txt\n")):
                changed = dict(original);changed[key] = value
                with self.subTest(key=key), self.assertRaises(ValueError):
                    check_git_context(changed, controller)
            after = {key+"-after": value for key,value in original.items() if key.startswith("product-")}
            check_git_context(after, controller, after=True)
            after["product-clean-after"] = b"?? extra.txt\n"
            with self.assertRaises(ValueError):
                check_git_context(after, controller, after=True)

        def test_final_flush_lateness_refuses_but_preserves_observation(self):
            with tempfile.TemporaryDirectory() as temporary:
                target = Path(temporary)/"result.json"
                clock = [1.0]
                class SlowFlush(io.StringIO):
                    def flush(self):
                        super().flush()
                        clock[0] = 10.0
                output = SlowFlush()
                value = observations_only({})
                with patch.object(time, "monotonic", side_effect=lambda: clock[0]), redirect_stdout(output):
                    with self.assertRaises(Hold):
                        finish(target, value, 10)
                self.assertEqual(json.loads(target.read_bytes()), value)
                self.assertIs(json.loads(output.getvalue())["qualification"], False)

        def test_oversize_result_stops_before_new_file(self):
            with patch.object(os, "open", side_effect=AssertionError("must not open")) as opened:
                with self.assertRaises(ValueError):
                    write_new(Path("/unused"), b"x"*(LIMITS["result_bytes"]+1))
                opened.assert_not_called()


        def test_terminal_query_observation_keeps_leader_unreaped(self):
            from types import SimpleNamespace
            process = SimpleNamespace(pid=123, returncode=None)
            with patch.object(os, "waitid", return_value=SimpleNamespace(si_pid=123)) as observed:
                self.assertTrue(leader_terminal_without_reap(process))
            self.assertEqual(observed.call_args.args, (os.P_PID, 123, os.WEXITED | os.WNOHANG | os.WNOWAIT))
            self.assertIsNone(process.returncode)

        def test_group_cleanup_signals_only_before_reaping_leader(self):
            from types import SimpleNamespace
            events, clock = [], [0.0]
            process = SimpleNamespace(pid=123, returncode=None)
            def reap(timeout):
                events.append(("reap", timeout))
                process.returncode = 0
                return 0
            process.wait = reap
            def send(pgid, sig):
                if sig:
                    self.assertIsNone(process.returncode)
                    events.append(("signal", sig))
                else:
                    events.append(("absence", sig))
                    raise ProcessLookupError()
            with patch.object(os, "waitid", return_value=SimpleNamespace(si_pid=123)), \
                    patch.object(os, "getpgid", return_value=123), patch.object(os, "killpg", side_effect=send), \
                    patch.object(time, "monotonic", side_effect=lambda: clock[0]), \
                    patch.object(time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0]+seconds)):
                self.assertTrue(stop_group(process))
            self.assertEqual([kind for kind, _value in events], ["signal", "signal", "reap", "absence"])
            self.assertEqual([value for kind, value in events if kind == "signal"], [signal.SIGTERM, signal.SIGKILL])

        def test_terminal_query_at_its_deadline_is_not_an_on_time_result(self):
            from types import SimpleNamespace
            process = SimpleNamespace(pid=123, returncode=None)
            with patch.object(os, "waitid", return_value=SimpleNamespace(si_pid=123)), \
                    patch.object(time, "monotonic", return_value=5.0):
                self.assertFalse(query_finished_on_time(process, 5.0))
                self.assertTrue(query_finished_on_time(process, 5.1))
            self.assertIsNone(process.returncode)

        def test_reaped_leader_never_receives_another_group_signal(self):
            from types import SimpleNamespace
            with patch.object(os, "killpg", side_effect=AssertionError("must not signal")) as sent:
                self.assertFalse(stop_group(SimpleNamespace(pid=123, returncode=0)))
            sent.assert_not_called()

    expected = {
        "test_disabled_policy_stops_before_file_or_tool_observation",
        "test_fixed_source_version_bounds_and_no_approval_policy",
        "test_clean_environment_does_not_inherit_tokens_or_overrides",
        "test_unknown_probe_is_rejected_before_process_creation",
        "test_probe_rejects_extra_environment_before_process_creation",
        "test_observed_digests_never_create_approved_execution_state",
        "test_same_fd_plain_file_controls_refuse_extent_mode_and_alias",
        "test_git_context_refuses_stale_source_dirty_state_and_other_parent",
        "test_final_flush_lateness_refuses_but_preserves_observation",
        "test_oversize_result_stops_before_new_file",
        "test_terminal_query_observation_keeps_leader_unreaped",
        "test_group_cleanup_signals_only_before_reaping_leader",
        "test_reaped_leader_never_receives_another_group_signal",
        "test_terminal_query_at_its_deadline_is_not_an_on_time_result",
    }
    if set(unittest.defaultTestLoader.getTestCaseNames(EnvironmentSourceTests)) != expected:
        raise ValueError("exact environment Source controls changed")
    class Recorded(unittest.TextTestResult):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs); self.seen=[]; self.passed=[]
        def startTest(self, test):
            self.seen.append(test.id()); super().startTest(test)
        def addSuccess(self, test):
            self.passed.append(test.id()); super().addSuccess(test)
    started = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2, resultclass=Recorded).run(
        unittest.TestSuite(EnvironmentSourceTests(name) for name in sorted(expected)))
    elapsed = time.monotonic()-started
    summary = {"schema": "hepta.audit.resource-v2-environment-source-controls.v1",
               "tests_run": result.testsRun, "seen": result.seen, "passed": result.passed,
               "errors": len(result.errors), "failures": len(result.failures), "skips": len(result.skipped),
               "expected_failures": len(result.expectedFailures), "unexpected_successes": len(result.unexpectedSuccesses),
               "elapsed_seconds": elapsed, "audit": counts, "environment_probe_executed": False,
               "hia_qualification": False, "runtime": sys.version}
    print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
    passed = (result.wasSuccessful() and result.testsRun == 14 and len(set(result.seen)) == 14
              and set(result.seen) == set(result.passed) and not result.skipped
              and not result.expectedFailures and not result.unexpectedSuccesses
              and not any(counts.values()) and elapsed < 30)
    raise SystemExit(0 if passed else 1)

if __name__ == "__main__":
    if sys.argv[1:] == ["--source-controls"]:
        source_controls()
    else:
        main()
