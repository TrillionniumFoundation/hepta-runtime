"""Run the original OS groups on the exact already-qualified packing tuple."""
from pathlib import Path
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import traceback

os.umask(0o022)
OUT = Path("/home/qq/hia-current-service-a205-v2/authority-os-fe512d82-new-origin-r1")
assert OUT.parent.resolve(strict=True) == OUT.parent
OUT.mkdir(mode=0o700)
PYTHON = "/home/qq/hia-root-a205-cold/full-ci-prerequisites-v1/venv/bin/python"
PACKING_RUN = Path("/home/qq/hia-current-service-a205-v2/authority-packing-fe512d82-new-origin-r1")
RUNTIME = PACKING_RUN / "repository"
AUTHOR = OUT / "author-repository"
HEPTA = Path("/home/qq/hia-root-a205-cold/Hepta-main-03b2")
CHAIN = Path("/home/qq/hia-root-a205-cold/requalified-origin-03b2-a205-v2")
RUNTIME_COMMIT = "fe512d82019e6b93007c01875e2d7b145153068b"
RUNTIME_TREE = "73b11b4ec83b547f57def3f6fe5dae6ddea3f461"
AUTHOR_COMMIT = "6a432dc1e4cb0d75fb3437d059d1c17e06273f23"
PACKING_AUTHOR = "9ebb8350e99f9d621f4b9ec91994ce8cd0e87b99"
AUTHOR_TREE = "f36b1be48720f3beb1a512adb3797872f7de22e7"
HEPTA_COMMIT = "03b2e88c5c4b512d72331cc9870909ef59ea5556"
HEPTA_TREE = "fba47fd1fb257411a68c8f3f0ae3f29716151ae4"
QUALIFIER = AUTHOR / "hia/authoring/current_authority_g3/run_os.py"
REPORT_SHA = "4a7132deeabbb8ed5a5fcd6aa95f50e08354d957cfbc0c43488fd1598cdb89ff"
DRIVER_SHA = "e1288d3511d704e7650d09a0df784c20d183f3b717881d45a198fa7a54c89fab"
pin = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
record = {"schema": "hia-current-authority-os-orchestrator.v1", "status": "RUNNING",
    "runtime_commit": RUNTIME_COMMIT, "runtime_tree": RUNTIME_TREE, "author_commit": AUTHOR_COMMIT,
    "author_tree": AUTHOR_TREE, "hepta_commit": HEPTA_COMMIT, "hepta_tree": HEPTA_TREE,
    "prior_packing": str(PACKING_RUN / "packing"), "original_suite_timeout_seconds": 120,
    "original_os_test_groups": {"loader": 5, "transport": 6},
    "original_compile_owner_budgets": {"wall": 20, "cpu": 10, "cleanup": 3},
    "pid": os.getpid(), "parent_pid": os.getppid(), "pgid": os.getpgid(0),
    "production_activated": False, "commands": [], "setup_commands": [],
    "prior_reader_failure_retained": "/home/qq/hia-current-service-a205-v2/authority-os-f5cf6faf-03b2-r1",
    "packing_qualification_author": PACKING_AUTHOR}

def publish():
    raw = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
    with (OUT / "DRIVER_REPORT.tmp").open("wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    (OUT / "DRIVER_REPORT.tmp").replace(OUT / "DRIVER_REPORT.json")

def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args],
        env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0"), timeout=30)

def identity(root, expected):
    assert git(root, "status", "--porcelain=v1", "--untracked-files=all") == b""
    actual = {"commit": git(root, "rev-parse", "HEAD").decode().strip(),
              "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}
    assert actual == expected, (actual, expected)
    return actual

def command(argv):
    row = {"label": "actual-os", "argv": argv, "outer_timeout_seconds": 3600,
           "timed_out": False, "started": False}
    record["commands"].append(row)
    started = time.monotonic()
    process = None
    try:
        with (OUT / "actual-os.stdout").open("xb") as stdout, (OUT / "actual-os.stderr").open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=OUT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0"), stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, start_new_session=True)
            row.update(started=True, pid=process.pid, pgid=process.pid, parent_pid=os.getpid())
            publish()
            try:
                row["returncode"] = process.wait(timeout=3600)
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                os.killpg(process.pid, signal.SIGKILL)
                row["owned_group_cleanup_attempted"] = True
                row["returncode"] = process.wait(timeout=3)
    finally:
        row["elapsed_seconds"] = time.monotonic() - started
        for stream in ("stdout", "stderr"):
            path = OUT / ("actual-os." + stream)
            if path.exists(): row[stream] = {"path": path.name, **pin(path.read_bytes())}
        publish()
    assert row.get("returncode") == 0 and row["timed_out"] is False, "actual original OS qualification failed"

started = time.monotonic()
try:
    raw_args = Path("/proc/self/cmdline").read_bytes().split(b"\0")
    source = raw_args[raw_args.index(b"-c") + 1] if b"-c" in raw_args else Path(__file__).read_bytes()
    (OUT / "DRIVER_SOURCE.py").write_bytes(source)
    record["driver_source"] = pin(source)
    previous = Path(record["prior_reader_failure_retained"])
    failure_raw = (previous / "actual-os.stderr").read_bytes()
    assert pin(failure_raw) == {"bytes":2197, "sha256":"a1c3246784cf6d767b7fc24550bb93f44b375c6a12ba61140e62ac0f8c61ae76"}
    assert json.loads((previous / "DRIVER_REPORT.json").read_bytes())["status"] == "FAIL"
    record["original_reader_failure"] = pin(failure_raw)
    for label, argv in [
        ("clone-author", ["git","clone","--no-hardlinks","--no-checkout","--single-branch","--depth=1",
            "file://" + str(PACKING_RUN / "author-repository"), str(AUTHOR)]),
        ("set-origin", ["git","-C",str(AUTHOR),"remote","set-url","origin",
            "https://github.com/TrillionniumFoundation/hepta-runtime.git"]),
        ("fetch-author", ["git","-C",str(AUTHOR),"fetch","--no-tags","--depth=1","--filter=blob:none","origin",AUTHOR_COMMIT]),
        ("checkout-author", ["git","-C",str(AUTHOR),"checkout","--detach",AUTHOR_COMMIT])]:
        tick = time.monotonic()
        with (OUT/(label+".stdout")).open("xb") as stdout, (OUT/(label+".stderr")).open("xb") as stderr:
            process = subprocess.run(argv, stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,timeout=120,
                env=dict(os.environ,GIT_OPTIONAL_LOCKS="0",GIT_TERMINAL_PROMPT="0"))
        row = {"label":label,"argv":argv,"returncode":process.returncode,"elapsed_seconds":time.monotonic()-tick,
            "timeout_seconds":120,"stdout":pin((OUT/(label+".stdout")).read_bytes()),
            "stderr":pin((OUT/(label+".stderr")).read_bytes())}
        record["setup_commands"].append(row);publish()
        assert process.returncode == 0, "explicit isolated author setup failed: "+label
    record["runtime_source"] = identity(RUNTIME, {"commit": RUNTIME_COMMIT, "tree": RUNTIME_TREE})
    record["author_source"] = identity(AUTHOR, {"commit": AUTHOR_COMMIT, "tree": AUTHOR_TREE})
    record["compiler_source"] = identity(HEPTA, {"commit": HEPTA_COMMIT, "tree": HEPTA_TREE})
    packing_raw = (PACKING_RUN / "packing/QUALIFICATION.json").read_bytes()
    driver_raw = (PACKING_RUN / "DRIVER_REPORT.json").read_bytes()
    assert pin(packing_raw) == {"bytes": 177587, "sha256": REPORT_SHA}
    assert pin(driver_raw) == {"bytes": 30636, "sha256": DRIVER_SHA}
    assert json.loads(packing_raw)["status"] == "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"
    assert json.loads(driver_raw)["status"] == "PASS"
    record["actual_packing_report"] = pin(packing_raw)
    record["actual_packing_driver_report"] = pin(driver_raw)
    qualifier_raw = QUALIFIER.read_bytes()
    assert pin(qualifier_raw) == {"bytes": 13448, "sha256": "fdf15bed67c821e94b586c9fbabb0b5ad59dee814e1de44b417acc8dfe8206b2"}
    assert qualifier_raw == git(AUTHOR, "show", AUTHOR_COMMIT + ":hia/authoring/current_authority_g3/run_os.py")
    record["qualifier"] = {"path": str(QUALIFIER), **pin(qualifier_raw)}
    argv = ["--runtime", str(RUNTIME / "hia"), "--hepta", str(HEPTA), "--cold", str(CHAIN / "cold.json"),
        "--packing", str(PACKING_RUN / "packing"), "--output", str(OUT / "qualification"),
        "--g3-baseline", str(CHAIN / "modular-chain"), "--g3-generations", str(CHAIN / "recursive-bool-generations"),
        "--packing-driver-report", str(PACKING_RUN / "DRIVER_REPORT.json"),
        "--expected-runtime-commit", RUNTIME_COMMIT, "--expected-runtime-tree", RUNTIME_TREE,
        "--expected-hepta-commit", HEPTA_COMMIT, "--expected-hepta-tree", HEPTA_TREE,
        "--producer-commit", AUTHOR_COMMIT, "--compiler-profile", "native/public_hia_service_compiler_03b2_requalified_origin_v2.json",
        "--packing-producer-commit", PACKING_AUTHOR, "--packing-report-sha256", REPORT_SHA,
        "--packing-driver-report-sha256", DRIVER_SHA]
    bootstrap = ("import sys\np=" + repr(str(QUALIFIER)) + "\nr=" + repr(qualifier_raw)
        + "\nsys.argv=[p,*sys.argv[1:]]\ng={'__name__':'__main__','__file__':p,'__package__':None,'__spec__':None}\n"
        + "exec(compile(r,p,'exec',dont_inherit=True),g)\n")
    (OUT / "CAPTURED_QUALIFIER.py").write_bytes(qualifier_raw)
    publish()
    command([PYTHON, "-I", "-B", "-c", bootstrap, *argv])
    result_raw = (OUT / "qualification/QUALIFICATION.json").read_bytes()
    result = json.loads(result_raw)
    assert result["status"] == "CURRENT_NATIVE_ORIGINAL_OS_11_GROUPS_PASS"
    for label, expected in (("loader", 5), ("transport", 6)):
        row = result["results"][label]
        assert row["status"] == "PASS" and row["tests_run"] == row["expected_tests"] == expected
        assert row["counts_match"] is True and row["counts"] == row["expected_counts"]
        assert all(row[k] == 0 for k in ("failures", "errors", "skipped", "expected_failures", "unexpected_successes"))
    assert QUALIFIER.read_bytes() == qualifier_raw
    assert (PACKING_RUN / "packing/QUALIFICATION.json").read_bytes() == packing_raw
    assert (PACKING_RUN / "DRIVER_REPORT.json").read_bytes() == driver_raw
    identity(RUNTIME, record["runtime_source"]); identity(AUTHOR, record["author_source"]); identity(HEPTA, record["compiler_source"])
    record.update(status="PASS", qualification={"path": "qualification/QUALIFICATION.json", **pin(result_raw)},
        result_status=result["status"], results=result["results"])
except BaseException:
    record.update(status="FAIL", error=traceback.format_exc())
    raise
finally:
    record["elapsed_seconds"] = time.monotonic() - started
    publish()
    print(json.dumps({"status": record["status"], "elapsed_seconds": record["elapsed_seconds"]}, sort_keys=True), flush=True)
