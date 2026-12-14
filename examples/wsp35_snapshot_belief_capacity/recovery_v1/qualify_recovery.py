"""Mock-only recovery admission qualification; no host files or child are used."""
import ast, datetime, hashlib, io, json, sys, types
from pathlib import PurePosixPath

def run_qualification(gate_text, protocol_text, fence_text):
    protocol = json.loads(protocol_text)
    parsed = ast.parse(gate_text)
    allowed = {"argparse", "datetime", "hashlib", "json", "os", "re", "stat",
               "subprocess", "sys", "time"}
    for n in ast.walk(parsed):
        if isinstance(n, ast.Import):
            assert all(x.name in allowed for x in n.names)
        if isinstance(n, ast.ImportFrom):
            assert n.module == "pathlib"
    digest = lambda s: hashlib.sha256(s.encode()).hexdigest()
    assert digest(gate_text) == protocol["recovery_gate_sha256"]
    checks = [{"name": "AST_stdlib_only_gate_identity_bound", "passed": True}]
    observed = []
    for scenario in ("bad_fence_sha", "original_unit_live", "unknown_known_PID",
                     "shared_claim_exists", "changed_fence_directory_identity"):
        ns = {"__name__": "pure_qualification", "__file__": "/fixture/recovery_gate.py"}
        exec(compile(parsed, "/fixture/recovery_gate.py", "exec"), ns)
        receipts, execs, creations, queries = [], [], [], []
        item = protocol["known_candidate_checks"][0]
        memory = {
            "/fixture/protocol.json": protocol_text.encode(),
            "/fixture/recovery_gate.py": gate_text.encode(),
            protocol["original_job"]["retirement_fence_path"]:
                (fence_text + (" " if scenario == "bad_fence_sha" else "")).encode(),
            "/proc/sys/kernel/random/boot_id": (item["boot_id"] + "\n").encode(),
            "/proc/" + str(item["pid"]) + "/cmdline": b"python3.12\0metadata_probe.py\0",
            "/proc/" + str(item["pid"]) + "/cgroup": b"0::/unattributed.service\n",
        }
        class FakePath:
            def __init__(self, value): self.value = str(value)
            def __str__(self): return self.value
            def __truediv__(self, x): return FakePath(self.value + "/" + str(x))
            @property
            def parent(self): return FakePath(PurePosixPath(self.value).parent)
            @property
            def name(self): return PurePosixPath(self.value).name
            def absolute(self): return self
            def mkdir(self, **kw): creations.append((self.value, kw))
            def lstat(self):
                if scenario == "shared_claim_exists" and self.value == protocol["recovery"]["shared_scientific_claim_dir"]:
                    return types.SimpleNamespace(st_mode=0o040700)
                raise FileNotFoundError("mock absent")
            def read_text(self, **kw): return memory[self.value].decode()
            def open(self, mode): return io.BytesIO(memory[self.value])
        ns["Path"] = FakePath
        def mocked_bound(path, expected):
            raw = memory[str(path)]
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("mock sealed input SHA mismatch")
            return raw
        ns["bound"] = mocked_bound
        fence = json.loads(fence_text)
        def mocked_identity(path):
            key = "launch_lock_identity" if str(path).endswith("/launch.lock") else "directory_identity"
            v = dict(fence[key])
            if scenario == "changed_fence_directory_identity" and key == "directory_identity":
                v["inode"] += 1
            return v
        ns["identity"] = mocked_identity
        ns["proc_identity"] = lambda directory: {"uid": item["uid"], "start_ticks": item["start_ticks"]}
        ns["write"] = lambda path, obj: receipts.append((str(path), obj))
        def no_exec(*args):
            execs.append(args)
            raise AssertionError("forbidden mock exec reached")
        ns["os"] = types.SimpleNamespace(umask=lambda mode: None, execv=no_exec)
        def mocked_unit(command, **kw):
            queries.append(command)
            raw = ("LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\n")
            if scenario == "original_unit_live":
                raw = raw.replace("LoadState=not-found", "LoadState=loaded").replace("MainPID=0", "MainPID=123")
            return types.SimpleNamespace(stdout=raw.encode(), stderr=b"", returncode=0)
        ns["subprocess"] = types.SimpleNamespace(run=mocked_unit, PIPE=-1)
        saved = sys.argv
        sys.argv = ["recovery_gate.py", "--recovery-protocol", "/fixture/protocol.json",
                    "--recovery-protocol-sha256", digest(protocol_text),
                    "--publication-commit", "1" * 40]
        rejected = None
        try:
            ns["main"]()
        except ValueError as error:
            rejected = str(error)
        finally:
            sys.argv = saved
        assert rejected is not None, scenario
        assert not execs, scenario
        failure = [v for path, v in receipts if path.endswith("RECOVERY_GATE_FAILURE.json")]
        admission = [v for path, v in receipts if path.endswith("RECOVERY_ADMISSION.json")]
        assert len(failure) == 1 and not admission, scenario
        assert failure[0]["historical_possible_lp_calls_max"] == 1
        assert failure[0]["new_possible_lp_calls_max"] == 0
        assert failure[0]["campaign_possible_lp_calls_max"] == 1
        assert failure[0]["original_outcome"] == "unknown"
        assert len(creations) == 1 and creations[0][0] == protocol["recovery"]["context_dir"]
        checks.append({"name": scenario + "_rejected_before_exec", "passed": True})
        observed.append({"scenario": scenario, "mock_exec_calls": len(execs),
                         "mock_unit_queries": len(queries), "failure": rejected})
    # The isolated unit predicate accepts both absent scopes without a subprocess.
    ns = {"__name__": "pure_unit_qualification", "__file__": "/fixture/gate.py"}
    exec(compile(parsed, "/fixture/gate.py", "exec"), ns)
    raw = b"LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\n"
    calls = []
    def missing_unit(command, **kw):
        calls.append(command)
        return types.SimpleNamespace(stdout=raw, stderr=b"", returncode=0)
    ns["subprocess"] = types.SimpleNamespace(run=missing_unit, PIPE=-1)
    assert len(ns["unit_probe"](protocol["original_job"]["unit"])) == 2
    assert len(calls) == 2
    checks.append({"name": "two_absent_scopes_accepted_using_mock_queries", "passed": True})
    assert protocol["original_job"]["runtime_key"] != protocol["recovery"]["runtime_key"]
    assert protocol["original_job"]["possible_lp_calls_max"] == 1
    assert protocol["recovery"]["new_independent_lp_calls_max"] == 1
    assert protocol["aggregate_cost"]["total_possible_lp_calls_max"] == 2
    checks.append({"name": "distinct_runtime_key_and_retained_cumulative_upper_two", "passed": True})
    return {
        "schema": "wsp35-recovery-pure-control-qualification-v1",
        "status": "passed", "gate_sha256": digest(gate_text),
        "protocol_sha256": digest(protocol_text), "check_count": len(checks),
        "checks": checks, "mock_main_failure_cases": observed,
        "actual_subprocesses": 0, "actual_proc_reads": 0,
        "actual_model_calls": 0, "actual_lp_calls": 0, "actual_native_calls": 0,
        "actual_snapshot_reads": 0, "actual_context_or_claim_created": False,
        "coverage_limit": "AST and five mocked main rejection paths plus mocked unit acceptance; no actual host gate execution",
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
