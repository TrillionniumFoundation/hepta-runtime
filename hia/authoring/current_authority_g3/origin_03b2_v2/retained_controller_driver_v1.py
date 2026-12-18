"""Run the unchanged eight-group controller and exact corpus on the actual cache."""
from pathlib import Path
import gzip
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import traceback

os.umask(0o022)
OUT = Path("/home/qq/hia-current-service-a205-v2/authority-controller-f5cf6faf-03b2-r1")
assert OUT.parent.resolve(strict=True) == OUT.parent
OUT.mkdir(mode=0o700)
PYTHON = "/home/qq/hia-root-a205-cold/full-ci-prerequisites-v1/venv/bin/python"
PACKING_RUN = Path("/home/qq/hia-current-service-a205-v2/authority-native-f5cf6faf-03b2-r4")
CACHE_RUN = Path("/home/qq/hia-current-service-a205-v2/authority-cache-f5cf6faf-03b2-r3")
RUNTIME = PACKING_RUN / "repository"
AUTHOR = OUT / "author-repository"
HEPTA = Path("/home/qq/hia-root-a205-cold/Hepta-main-03b2")
CHAIN = Path("/home/qq/hia-root-a205-cold/current-main-03b2-v1")
RUNTIME_COMMIT = "f5cf6fafabdd3355f4145bb950c7a80f2ac85ebc"
RUNTIME_TREE = "7f32f8bbd94cbdfe173f1a6b8d1b1abcb51e8559"
AUTHOR_COMMIT = "59a3ded13661333d63f4a3cbd25a7e2c9c796f19"
AUTHOR_TREE = "09ea8a31a8c69d56bfce0e766003391817c86a1f"
PACKING_AUTHOR = "095b1b01c1ee162b509afd48941cc9ff15258634"
CACHE_AUTHOR = "e221681a708cd10a678a7c1b42cc2d6dc33033f9"
HEPTA_COMMIT = "03b2e88c5c4b512d72331cc9870909ef59ea5556"
HEPTA_TREE = "fba47fd1fb257411a68c8f3f0ae3f29716151ae4"
QUALIFIER = AUTHOR / "hia/authoring/current_authority_g3/run_controller.py"
PACKING_REPORT_SHA = "f816bbb684dfe4ec92df72fa6618a4c2511673df60d9cd08c605ca577c06ef95"
PACKING_DRIVER_SHA = "0c3ebb518374c789e46e1722041e7f1834c20b348d300600389ebc6f515a5828"
CACHE_REPORT_SHA = "d41db340c79b663c4c10f5a543a9d997b83a26d809f534b58c17d8dfcc7521eb"
CACHE_DRIVER_SHA = "09b3c47f669579b4986b1709032d398bb81bbb12f210c91c91dbc9c6c006dc22"
CORPUS = {"bytes": 16804536, "sha256": "0fb2139e283d23c148a257c0967f93bc064a2ed2e3d8130455243ea7adf9886f"}
pin = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
record = {"schema": "hia-current-authority-controller-orchestrator.v1", "status": "RUNNING",
    "runtime_commit": RUNTIME_COMMIT, "runtime_tree": RUNTIME_TREE, "author_commit": AUTHOR_COMMIT,
    "author_tree": AUTHOR_TREE, "hepta_commit": HEPTA_COMMIT, "hepta_tree": HEPTA_TREE,
    "prior_packing": str(PACKING_RUN / "packing"), "prior_cache": str(CACHE_RUN / "qualification"),
    "original_replay_timeout_seconds": 60, "original_controller_tests": 8, "original_corpus_rows": 122,
    "original_compile_owner_budgets": {"wall": 20, "cpu": 10, "cleanup": 3},
    "pid": os.getpid(), "parent_pid": os.getppid(), "pgid": os.getpgid(0),
    "production_activated": False, "separate_nineteen_role_installation_qualified": False,
    "commands": [], "setup_commands": [], "packing_qualification_author": PACKING_AUTHOR,
    "cache_qualification_author": CACHE_AUTHOR}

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
    row = {"label": "actual-controller", "argv": argv, "outer_timeout_seconds": 3600,
           "timed_out": False, "started": False}
    record["commands"].append(row)
    started = time.monotonic()
    process = None
    try:
        with (OUT / "actual-controller.stdout").open("xb") as stdout, (OUT / "actual-controller.stderr").open("xb") as stderr:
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
            path = OUT / ("actual-controller." + stream)
            if path.exists(): row[stream] = {"path": path.name, **pin(path.read_bytes())}
        publish()
    assert row.get("returncode") == 0 and row["timed_out"] is False, "actual complete original controller qualification failed"

started = time.monotonic()
try:
    raw_args = Path("/proc/self/cmdline").read_bytes().split(b"\0")
    source = raw_args[raw_args.index(b"-c") + 1] if b"-c" in raw_args else Path(__file__).read_bytes()
    (OUT / "DRIVER_SOURCE.py").write_bytes(source)
    record["driver_source"] = pin(source)
    for label, argv in [
        ("clone-author", ["git", "clone", "--no-hardlinks", "--no-checkout", "--single-branch", "--depth=1",
            "file:///home/qq/hia-current-service-a205-v2/authority-cache-f5cf6faf-03b2-r3/author-repository", str(AUTHOR)]),
        ("set-origin", ["git", "-C", str(AUTHOR), "remote", "set-url", "origin",
            "https://github.com/TrillionniumFoundation/hepta-runtime.git"]),
        ("fetch-author", ["git", "-C", str(AUTHOR), "fetch", "--no-tags", "--depth=1", "--filter=blob:none", "origin", AUTHOR_COMMIT]),
        ("checkout-author", ["git", "-C", str(AUTHOR), "checkout", "--detach", AUTHOR_COMMIT])]:
        tick = time.monotonic()
        with (OUT / (label + ".stdout")).open("xb") as stdout, (OUT / (label + ".stderr")).open("xb") as stderr:
            process = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, timeout=120,
                env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0"))
        row = {"label": label, "argv": argv, "returncode": process.returncode, "elapsed_seconds": time.monotonic() - tick,
            "timeout_seconds": 120, "stdout": pin((OUT / (label + ".stdout")).read_bytes()),
            "stderr": pin((OUT / (label + ".stderr")).read_bytes())}
        record["setup_commands"].append(row); publish()
        assert process.returncode == 0, "explicit isolated author setup failed: " + label
    record["runtime_source"] = identity(RUNTIME, {"commit": RUNTIME_COMMIT, "tree": RUNTIME_TREE})
    record["author_source"] = identity(AUTHOR, {"commit": AUTHOR_COMMIT, "tree": AUTHOR_TREE})
    record["compiler_source"] = identity(HEPTA, {"commit": HEPTA_COMMIT, "tree": HEPTA_TREE})
    captures = {}
    for name, path, expected, status in [
        ("packing_report", PACKING_RUN / "packing/QUALIFICATION.json", {"bytes": 176684, "sha256": PACKING_REPORT_SHA}, "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS"),
        ("packing_driver_report", PACKING_RUN / "DRIVER_REPORT.json", {"bytes": 11292, "sha256": PACKING_DRIVER_SHA}, "PASS"),
        ("cache_report", CACHE_RUN / "qualification/QUALIFICATION.json", {"bytes": 166424, "sha256": CACHE_REPORT_SHA}, "CURRENT_NATIVE_ORIGINAL_PACKER_CACHE_CHECKOUT_PASS"),
        ("cache_driver_report", CACHE_RUN / "DRIVER_REPORT.json", {"bytes": 29117, "sha256": CACHE_DRIVER_SHA}, "PASS")]:
        raw = path.read_bytes()
        assert pin(raw) == expected and json.loads(raw)["status"] == status
        captures[path] = raw; record["actual_" + name] = expected
    qualifier_raw = QUALIFIER.read_bytes()
    assert pin(qualifier_raw) == {"bytes": 18202, "sha256": "0ad93b99398adaf12966f01dc3782df6cbd7bd36f0d2d9f45ff98842fef93f61"}
    assert qualifier_raw == git(AUTHOR, "show", AUTHOR_COMMIT + ":hia/authoring/current_authority_g3/run_controller.py")
    record["qualifier"] = {"path": str(QUALIFIER), **pin(qualifier_raw)}
    argv = ["--runtime", str(RUNTIME / "hia"), "--hepta", str(HEPTA), "--cold", str(CHAIN / "cold.json"),
        "--packing", str(PACKING_RUN / "packing"), "--cache", str(CACHE_RUN / "qualification"),
        "--output", str(OUT / "qualification"), "--g3-baseline", str(CHAIN / "modular-chain"),
        "--g3-generations", str(CHAIN / "recursive-bool-generations"),
        "--packing-driver-report", str(PACKING_RUN / "DRIVER_REPORT.json"),
        "--cache-driver-report", str(CACHE_RUN / "DRIVER_REPORT.json"),
        "--expected-runtime-commit", RUNTIME_COMMIT, "--expected-runtime-tree", RUNTIME_TREE,
        "--expected-hepta-commit", HEPTA_COMMIT, "--expected-hepta-tree", HEPTA_TREE,
        "--producer-commit", AUTHOR_COMMIT, "--compiler-profile", "native/public_hia_service_compiler_03b2_v2.json",
        "--packing-producer-commit", PACKING_AUTHOR, "--packing-report-sha256", PACKING_REPORT_SHA,
        "--packing-driver-report-sha256", PACKING_DRIVER_SHA,
        "--cache-producer-commit", CACHE_AUTHOR, "--cache-report-sha256", CACHE_REPORT_SHA,
        "--cache-driver-report-sha256", CACHE_DRIVER_SHA]
    bootstrap = ("import sys\np=" + repr(str(QUALIFIER)) + "\nr=" + repr(qualifier_raw)
        + "\nsys.argv=[p,*sys.argv[1:]]\ng={'__name__':'__main__','__file__':p,'__package__':None,'__spec__':None}\n"
        + "exec(compile(r,p,'exec',dont_inherit=True),g)\n")
    (OUT / "CAPTURED_QUALIFIER.py").write_bytes(qualifier_raw)
    publish()
    command([PYTHON, "-I", "-B", "-c", bootstrap, *argv])
    result_raw = (OUT / "qualification/QUALIFICATION.json").read_bytes()
    result = json.loads(result_raw)
    assert result["status"] == "CURRENT_NATIVE_ORIGINAL_CONTROLLER_CORPUS_PASS"
    row = result["result"]
    assert row["status"] == "PASS" and type(row["tests_run"]) is int and row["tests_run"] == row["expected_tests"] == 8
    assert row["counts_match"] is True and row["counts"] == row["expected_counts"] and row["rust_corpus_rows"] == 122
    assert all(type(row[k]) is int and row[k] == 0 for k in ("failures", "errors", "skipped", "expected_failures", "unexpected_successes"))
    assert result["process"]["timeout_seconds"] == 60 and result["process"]["returncode"] == 0 and result["process"]["timed_out"] is False
    corpus = gzip.decompress((OUT / "qualification/controller/authority_cases.jsonl.gz").read_bytes())
    assert pin(corpus) == CORPUS == result["complete_corpus"]
    assert result["complete_original_cache_readback"]["complete_actual_producers"] == 12
    assert result["scope"]["separate_nineteen_role_installation_qualified"] is False
    assert QUALIFIER.read_bytes() == qualifier_raw and all(path.read_bytes() == raw for path, raw in captures.items())
    identity(RUNTIME, record["runtime_source"]); identity(AUTHOR, record["author_source"]); identity(HEPTA, record["compiler_source"])
    record.update(status="PASS", qualification={"path": "qualification/QUALIFICATION.json", **pin(result_raw)},
        result_status=result["status"], result=result["result"], process=result["process"],
        complete_original_semantic_corpus=CORPUS, original_replay_deadline_seconds=60)
except BaseException:
    record.update(status="FAIL", error=traceback.format_exc())
    raise
finally:
    record["elapsed_seconds"] = time.monotonic() - started
    publish()
    print(json.dumps({"status": record["status"], "elapsed_seconds": record["elapsed_seconds"]}, sort_keys=True), flush=True)
