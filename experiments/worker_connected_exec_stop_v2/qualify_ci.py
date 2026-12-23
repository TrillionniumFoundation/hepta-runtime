"""Actual Ubuntu 24 default-profile mechanism experiment, never Runtime qualification."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import time
import traceback
import types

BASE_RUNTIME = "7e6e30cd30f3b4b83286835e0a72ccb79e262d53"
CORE = "b0a7ad3ff2c01f1f68e4b03461c470bca355343b"
PREFIX = "experiments/worker_connected_exec_stop_v2/"
WORKFLOW = ".github/workflows/hia-worker-connected-exec-mechanism.yml"
EXPECTED_CASES = ("original_anonymous_memfd", "connected_exec_stop", "mutation_before_exec",
                  "existing_writer_refused", "replaced_locator_keeps_held_inode",
                  "expired_deadline_refused", "seize_failure_does_not_open_gate",
                  "tracer_death_before_verification")
FIXED = {
    PREFIX + "run_connected_exec_probe.py": (30462, "8872499f2a8468b25c96cf648d6e1023e20cb1fb71dd09a42fb628e91e761ed6"),
    PREFIX + "failed-worker.fixture.bin": (976, "a742d0ef42d30865a3b3036276ff926d5f73bc9dcac7f972cb21885ab503ab94"),
    "src/mcp/runtime/hia_worker_entry.py": (41555, "b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1"),
}
OWNER_PIN = (21476, "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea")
assert sys.flags.isolated and sys.dont_write_bytecode
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--runtime", type=Path, required=True)
parser.add_argument("--core", type=Path, required=True)
parser.add_argument("--expected-runtime", required=True)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
assert re.fullmatch("[0-9a-f]{40}", args.expected_runtime)
assert os.environ.get("GITHUB_ACTIONS") == "true"
run_id = os.environ.get("GITHUB_RUN_ID", "")
attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
assert re.fullmatch("[1-9][0-9]*", run_id) and re.fullmatch("[1-9][0-9]*", attempt)
assert os.environ.get("GITHUB_SHA") == args.expected_runtime
ROOT = args.output.absolute()
RUNTIME = args.runtime.absolute()
CORE_ROOT = args.core.absolute()
OWNER = CORE_ROOT / "tools/hia_selfhost_process_owner.py"
UNIT = "hia-connected-exec-" + run_id + "-" + attempt + ".service"
assert ROOT.parent.resolve(strict=True) == ROOT.parent
assert RUNTIME.resolve(strict=True) == RUNTIME and CORE_ROOT.resolve(strict=True) == CORE_ROOT
ROOT.mkdir(mode=0o700, exist_ok=False)
(ROOT / "tmp").mkdir(mode=0o700)
captured = {}
primary = None
started = time.monotonic()
report = {
    "schema": "hepta.audit.ubuntu24-connected-exec-mechanism.v1",
    "passed": False, "qualified": False, "runtime_modified": False, "policy_modified": False,
    "original_ubuntu24_runtime_failure_retained": True, "actual_original_ubuntu24_gate": False,
    "component_platform": "ubuntu-24.04-default-user-manager",
    "source_after": False, "source_admission_complete": False, "errors": [], "native_mechanism_cases": 0,
    "production_connected_custody_implemented": False,
    "original_failure": {"runtime": BASE_RUNTIME, "artifact_id": 17672865831,
                         "zip_bytes": 1806617,
                         "zip_sha256": "34e344fece80bb83d7075ad3984966355126c9dfcb90e72182400e29ba571de9",
                         "default_ubuntu24_qualified": False},
}
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def stamp(s):return tuple(getattr(s,k)for k in('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
def read(path,limit=32<<20):
 before=path.lstat();assert stat.S_ISREG(before.st_mode)and before.st_nlink==1 and before.st_size<=limit
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK);error=None
 try:
  assert stamp(os.fstat(fd))==stamp(before);raw=bytearray()
  while len(raw)<=before.st_size:
   part=os.read(fd,min(1<<20,before.st_size+1-len(raw)))
   if not part:break
   raw.extend(part)
  assert len(raw)==before.st_size and stamp(os.fstat(fd))==stamp(before)==stamp(path.lstat())
  return bytes(raw),stamp(before)
 except BaseException as e:error=e;raise
 finally:
  try:os.close(fd)
  except BaseException as e:
   if error is None:raise
   error.add_note('read close: '+repr(e))
def put(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o644);error=None
 try:
  os.fchmod(fd,0o644);pending=memoryview(raw)
  while pending:
   n=os.write(fd,pending)
   if n<=0:raise OSError('short write')
   pending=pending[n:]
  os.fsync(fd)
 except BaseException as e:error=e;raise
 finally:
  try:os.close(fd)
  except BaseException as e:
   if error is None:raise
   error.add_note('write close: '+repr(e))
 return pin(raw)
def save(path,value):return put(path,(json.dumps(value,sort_keys=True,indent=2)+'\n').encode())

def git(root, arguments, limit=1 << 20):
    command = ["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false",
               "-c", "gc.auto=0", "-C", str(root), *arguments]
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C",
                   "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                   "HOME": pwd.getpwuid(os.getuid()).pw_dir}
    try:
        done = subprocess.run(command, env=environment, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=10, check=False)
    except subprocess.TimeoutExpired as error:
        for name, raw in (("stdout", error.stdout or b""), ("stderr", error.stderr or b"")):
            try:
                put(ROOT / ("git-timeout-" + str(time.monotonic_ns()) + "-" + name), raw)
            except BaseException as second:
                error.add_note("Git timeout stream save: " + repr(second))
        raise
    assert len(done.stdout) <= limit and len(done.stderr) <= 16384
    if done.returncode != 0:
        put(ROOT / ("git-failure-" + str(time.monotonic_ns()) + "-stdout"), done.stdout)
        put(ROOT / ("git-failure-" + str(time.monotonic_ns()) + "-stderr"), done.stderr)
        raise ValueError("original Git read failed: " + repr(arguments))
    return done.stdout


def git_binding(root, expected, selected_paths, expected_parent=None):
    git_dir = (root / ".git").lstat()
    assert stat.S_ISDIR(git_dir.st_mode) and not stat.S_ISLNK(git_dir.st_mode)
    assert git(root, ["rev-parse", "HEAD"], 100).decode().strip() == expected
    raw_commit = git(root, ["cat-file", "commit", expected], 16384)
    assert hashlib.sha1(b"commit " + str(len(raw_commit)).encode() + b"\0" + raw_commit).hexdigest() == expected
    headers = raw_commit.split(b"\n\n", 1)[0].splitlines()
    trees = [line[5:].decode() for line in headers if line.startswith(b"tree ")]
    parents = [line[7:].decode() for line in headers if line.startswith(b"parent ")]
    assert len(trees) == 1 and re.fullmatch("[0-9a-f]{40}", trees[0])
    if expected_parent is not None:
        assert parents == [expected_parent]
    listing = git(root, ["ls-tree", "-rz", expected, "--", *selected_paths])
    entries = {}
    for line in listing.split(b"\0"):
        if not line:
            continue
        metadata, path = line.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        path = path.decode()
        assert path not in entries and mode == "100644" and kind == "blob"
        entries[path] = oid
    assert set(entries) == set(selected_paths)
    rows = {}
    for path in selected_paths:
        raw, physical = read(root / path, 1 << 20)
        git_raw = git(root, ["cat-file", "blob", expected + ":" + path])
        assert git_raw == raw
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        assert blob == entries[path]
        rows[path] = {**pin(raw), "blob": blob, "mode": "100644"}
        if str(root / path) in captured:
            assert captured[str(root / path)] == (raw, physical)
        else:
            captured[str(root / path)] = (raw, physical)
    return {"commit": expected, "tree": trees[0], "parents": parents,
            "raw_commit": pin(raw_commit), "source_rows": rows,
            "raw_commit_base64": base64.b64encode(raw_commit).decode()}


def manager_properties(returncode, stdout):
    assert type(returncode) is int and returncode == 0
    values = {}
    for line in stdout.decode("utf-8").splitlines():
        key, value = line.split("=", 1)
        assert key not in values
        values[key] = value
    assert set(values) == {"Version", "SystemState"} and values["Version"]
    assert values["SystemState"] in {"running", "degraded"}
    return values


runtime_paths = [*FIXED, PREFIX + "qualify_ci.py", PREFIX + "MANIFEST.json", WORKFLOW]
try:
    assert sys.platform == "linux" and os.uname().machine == "x86_64"
    assert os.getuid() == os.geteuid() != 0 and sys.version_info >= (3, 11)
    assert hasattr(os, "memfd_create") and hasattr(os, "pidfd_open")
    os_release_path = Path("/etc/os-release").resolve(strict=True)
    captured[str(os_release_path)] = read(os_release_path, 65536)
    os_release = {}
    for line in captured[str(os_release_path)][0].decode().splitlines():
        if line and not line.startswith("#"):
            key, value = line.split("=", 1)
            os_release[key] = value.strip('"')
    assert os_release["ID"] == "ubuntu" and os_release["VERSION_ID"] == "24.04"
    report["environment"] = {
        "os_release": os_release, "kernel": os.uname().release,
        "python": {"path": sys.executable, "version": sys.version},
        "uid": os.getuid(), "euid": os.geteuid(),
        "runner": {key: os.environ.get(key) for key in
                   ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")},
    }
    report["runtime_git"] = git_binding(RUNTIME, args.expected_runtime, runtime_paths, BASE_RUNTIME)
    report["core_git"] = git_binding(CORE_ROOT, CORE, ["tools/hia_selfhost_process_owner.py"])
    assert Path(__file__).resolve(strict=True) == RUNTIME / (PREFIX + "qualify_ci.py")
    for path, expected in FIXED.items():
        raw = captured[str(RUNTIME / path)][0]
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected
    owner_raw = captured[str(OWNER)][0]
    assert (len(owner_raw), hashlib.sha256(owner_raw).hexdigest()) == OWNER_PIN
    manifest = json.loads(captured[str(RUNTIME / (PREFIX + "MANIFEST.json"))][0])
    assert manifest["schema"] == "hepta.audit.connected-exec-mechanism-source.v1"
    assert manifest["base_runtime"] == BASE_RUNTIME and manifest["core"] == CORE
    assert manifest["qualified"] is False and manifest["runtime_modified"] is False
    assert manifest["cases"] == list(EXPECTED_CASES)
    assert manifest["probe"] == {"bytes": FIXED[PREFIX + "run_connected_exec_probe.py"][0],
                                  "sha256": FIXED[PREFIX + "run_connected_exec_probe.py"][1]}
    assert manifest["original_fixture"] == {"bytes": FIXED[PREFIX + "failed-worker.fixture.bin"][0],
                                             "sha256": FIXED[PREFIX + "failed-worker.fixture.bin"][1]}
    for output_name, path in (("run_connected_exec_probe.py", PREFIX + "run_connected_exec_probe.py"),
                              ("fixture.bin", PREFIX + "failed-worker.fixture.bin"),
                              ("original_entry.py", "src/mcp/runtime/hia_worker_entry.py")):
        put(ROOT / output_name, captured[str(RUNTIME / path)][0])
        captured[str(ROOT / output_name)] = read(ROOT / output_name)
    for command in ("/usr/bin/python3", "/usr/bin/systemd-run", "/usr/bin/systemctl", "/usr/bin/git"):
        actual = Path(command).resolve(strict=True)
        captured[str(actual)] = read(actual)
    policy_path = Path("/etc/apparmor.d/unprivileged_userns")
    captured[str(policy_path)] = read(policy_path, 65536)
    uid = os.getuid()
    runtime = Path("/run/user") / str(uid)
    runtime_stat = runtime.lstat()
    assert stat.S_ISDIR(runtime_stat.st_mode) and runtime_stat.st_uid == uid
    assert stat.S_IMODE(runtime_stat.st_mode) == 0o700 and runtime.resolve(strict=True) == runtime
    bus = runtime / "bus"
    bus_stat = bus.lstat()
    assert stat.S_ISSOCK(bus_stat.st_mode) and bus_stat.st_uid == uid
    assert Path("/sys/fs/cgroup/cgroup.controllers").is_file()
    env = {"PATH": "/usr/bin:/bin", "HOME": pwd.getpwuid(uid).pw_dir,
           "LANG": "C", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
           "TMPDIR": str(ROOT / "tmp"), "XDG_RUNTIME_DIR": str(runtime),
           "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(bus)}
    manager_command = ["/usr/bin/systemctl", "--user", "show", "--no-pager", "--property=Version,SystemState"]
    manager = subprocess.run(manager_command, env=env, stdin=subprocess.DEVNULL,
                             capture_output=True, timeout=5, check=False)
    assert len(manager.stdout) <= 16384 and len(manager.stderr) <= 4096
    report["manager"] = {"argv": manager_command, "returncode": manager.returncode,
                         "properties": manager_properties(manager.returncode, manager.stdout),
                         "stdout": put(ROOT / "manager.stdout", manager.stdout),
                         "stderr": put(ROOT / "manager.stderr", manager.stderr)}
    report["source_admission_complete"] = True
    report["source_before"] = {name: {**pin(value[0]), "physical": value[1]} for name, value in captured.items()}
    save(ROOT / "ENVIRONMENT.json", report["environment"])
    save(ROOT / "SOURCE_BEFORE.json", report["source_before"])
    argv = [
        "/usr/bin/systemd-run", "--user", "--quiet", "--collect", "--wait", "--pipe", "--unit=" + UNIT,
        "--property=KillMode=control-group", "--property=Restart=no", "--property=ProtectControlGroups=yes",
        "--property=NoNewPrivileges=yes", "--property=Delegate=no", "--property=CPUQuota=100%",
        "--property=MemoryMax=268435456", "--property=Nice=10",
        "--property=RuntimeMaxSec=8s", "--property=TimeoutStopSec=3s",
        "--setenv=PATH=/usr/bin:/bin", "--setenv=LANG=C", "--setenv=LC_ALL=C",
        "--setenv=PYTHONDONTWRITEBYTECODE=1", "--setenv=TMPDIR=" + str(ROOT / "tmp"),
        "/usr/bin/python3", "-I", "-S", "-B", str(ROOT / "run_connected_exec_probe.py"),
        str(ROOT / "fixture.bin"), str(ROOT / "original_entry.py"), str(ROOT / "cases"),
    ]
    report["invocation"] = {"argv": argv, "env": env, "cwd": str(ROOT),
                            "qualification_seconds": 20, "cleanup_seconds": 3,
                            "diagnostic_unit_whole_seconds": 8, "diagnostic_unit_cleanup_seconds": 3,
                            "production_remain_after_exit_lifecycle_tested": False}
    save(ROOT / "INVOCATION.json", report["invocation"])
    owner = types.ModuleType("connected_exec_original_process_owner")
    owner.__file__ = str(OWNER)
    sys.modules[owner.__name__] = owner
    exec(compile(owner_raw, str(OWNER), "exec", dont_inherit=True), owner.__dict__)
    value = owner.run_owned(argv, cwd=ROOT, env=env, stdout_path=ROOT / "stdout.log",
                            stderr_path=ROOT / "stderr.log", receipt_path=ROOT / "owner.json",
                            qualification_seconds=20, cleanup_seconds=3)
    report["owner"] = value
    receipt, _ = read(ROOT / "owner.json", 4 << 20)
    request, _ = read(ROOT / "owner.json.request.json", 4 << 20)
    assert hashlib.sha256(receipt).hexdigest() == value["receipt_sha256"]
    assert hashlib.sha256(request).hexdigest() == value["request_sha256"]
    requested = json.loads(request)
    assert requested["command"] == argv and requested["env"] == env
    assert requested["deadline_ns"] == requested["started_ns"] + 20000000000
    assert requested["qualification_seconds"] == 20 and requested["cleanup_seconds"] == 3
    cleanup = value["cleanup"]
    assert value["status"] == "OWNED_PROCESS_COMPLETED" and value["returncode"] == 0
    assert value["supervisor_returncode"] == 0 and value["exit_observed_before_deadline"]
    assert cleanup["complete"] and cleanup["leader_reaped"] and cleanup["observed_echild"]
    assert not cleanup["errors"] and not cleanup["remaining_direct_children"] and not cleanup["deadline_exceeded"]
    inner, _ = read(ROOT / "cases/REPORT.json", 1 << 20)
    observed = json.loads(inner)
    assert observed["schema"] == "hepta.audit.connected-exec-stop-mechanism-probe.v2"
    assert observed["passed"] and observed["echild"] and observed["inputs_content_and_physical_unchanged"]
    assert observed["qualified"] is False
    assert tuple(row["name"] for row in observed["cases"]) == EXPECTED_CASES
    assert all(row["passed"] for row in observed["cases"])
    assert observed["context"]["profile"] == "unprivileged_userns (enforce)"
    assert observed["context"]["no_new_privs"] == "1"
    report.update(passed=True, component_report=pin(inner), cases=observed["cases"],
                  native_mechanism_cases=len(observed["cases"]))
except BaseException as error:
    primary = error
    report.update(passed=False, error=repr(error), traceback=traceback.format_exc())
finally:
    if "env" in globals():
        try:
            stop = subprocess.run(["/usr/bin/systemctl", "--user", "stop", UNIT], env=env,
                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=3, check=False)
            report["owned_unit_stop"] = {"returncode": stop.returncode,
                "stdout": put(ROOT / "unit-stop.stdout", stop.stdout),
                "stderr": put(ROOT / "unit-stop.stderr", stop.stderr)}
            assert stop.returncode == 0 or (stop.returncode == 5 and b"not loaded" in stop.stderr)
        except BaseException as error:
            report["passed"] = False
            report["errors"].append("owned unit teardown: " + repr(error))
            if primary is None:
                primary = error
            else:
                primary.add_note("owned unit teardown: " + repr(error))
    for name, value in captured.items():
        try:
            assert read(Path(name)) == value
        except BaseException as error:
            report["passed"] = False
            report["errors"].append("source final: " + repr(error))
            if primary is None:
                primary = error
            else:
                primary.add_note("source final: " + repr(error))
    try:
        if "runtime_git" in report:
            assert git_binding(RUNTIME, args.expected_runtime, runtime_paths, BASE_RUNTIME) == report["runtime_git"]
        if "core_git" in report:
            assert git_binding(CORE_ROOT, CORE, ["tools/hia_selfhost_process_owner.py"]) == report["core_git"]
    except BaseException as error:
        report["passed"] = False
        report["errors"].append("Git final: " + repr(error))
        if primary is None:
            primary = error
        else:
            primary.add_note("Git final: " + repr(error))
    report["source_after"] = report["source_admission_complete"] and not report["errors"]
    for stream in ("stdout", "stderr"):
        try:
            raw, _ = read(ROOT / (stream + ".log"), 4 << 20)
            report[stream] = {**pin(raw), "text": raw.decode("utf-8", "strict")}
        except BaseException as error:
            report["passed"] = False
            if primary is None:
                primary = error
            else:
                primary.add_note("original stream: " + repr(error))
    report["elapsed_seconds"] = time.monotonic() - started
    if primary is not None:
        report["primary_notes"] = getattr(primary, "__notes__", [])
    try:
        final = save(ROOT / "REPORT.json", report)
        print(json.dumps({"passed": report["passed"], "report": str(ROOT / "REPORT.json"),
                          "qualified": False, **final}), flush=True)
    except BaseException as error:
        if primary is None:
            primary = error
        else:
            primary.add_note("final report publication: " + repr(error))
if primary is not None:
    raise primary
