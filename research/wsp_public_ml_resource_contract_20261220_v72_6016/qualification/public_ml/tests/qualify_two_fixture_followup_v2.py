#!/usr/bin/env python3
"""Two-case fixture repair; original 20-case failure is immutable, no production source change."""
import ast, copy, errno, hashlib, importlib, importlib.abc, importlib.util
import io, json, os, resource, signal, stat, sys, time, traceback, types, unittest
from contextlib import contextmanager, nullcontext, redirect_stdout
from dataclasses import asdict
from pathlib import Path

ROOT = Path("/home/qian-qi/.local/share/hepta-research/wsp601614-public-ml-resource-contract-v72")
OUT = Path("/home/qian-qi/wsp601614-public-ml-qualification-followup-v72")
EXPECTED_INDEX_SHA = "1dac15c6a330fe4ba19b1b8c47d03d3f279cf943fbf63b387c1f8da30b84a331"
PRIVATE = "public-ml-600s-work1g-art32m-v1"
INTERPRETER_SHA = "52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"
resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
resource.setrlimit(resource.RLIMIT_FSIZE, (32 << 20, 32 << 20))
os.umask(0o077)
START_CPU, START_WALL = time.process_time(), time.monotonic()
COUNTS = {"network_attempts": 0, "actual_local_fixture_children": 0,
          "provider_fixture_calls": 0, "adapter_fixture_execute_calls": 0}
RESULTS, OBSERVATIONS = [], {}

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def put(path, value):
    raw = value if isinstance(value, bytes) else canonical(value) + b"\n"
    with path.open("xb") as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    return {"bytes": len(raw), "sha256": sha(raw)}
def fresh(name):
    p = OUT / name
    p.mkdir(mode=0o700)
    return p
def checked_raw(path, expected):
    st = path.stat()
    if path.is_symlink() or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("source object changed")
    raw = path.read_bytes()
    if sha(raw) != expected:
        raise ValueError("source byte mismatch: " + str(path))
    return raw
raw_index = checked_raw(ROOT / "review/SOURCE_COMPLETE_METADATA.private.json", EXPECTED_INDEX_SHA)
INDEX = json.loads(raw_index)["files"]
for rel, item in INDEX.items():
    checked_raw(ROOT / rel, item["sha256"])
checked_raw(Path(sys.executable).resolve(), INTERPRETER_SHA)
if os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize < 96 << 20:
    raise RuntimeError("insufficient bounded qualification space")
OUT.mkdir(mode=0o700)
os.chdir(OUT)
put(OUT / "CLAIM.json", {"schema": "wsp-public-ml-offline-qualification-v1",
    "key": "wsp601614-public-ml-v72-two-fixture-followup-v2",
    "cloud_dispatches": 0, "installed_mutations": 0,
    "source_index_sha256": EXPECTED_INDEX_SHA, "interpreter_sha256": INTERPRETER_SHA,
    "parent_CPU_soft_hard": [5, 6], "wall_guard": 15,
    "inherited_test_AS_bytes": 256 << 20, "local_fixture_children_cap": 0})

def audit(event, args):
    if event.startswith("socket.") or event in {"urllib.Request", "http.client.connect"}:
        COUNTS["network_attempts"] += 1
        raise RuntimeError("offline qualification forbids network")
    if event in {"os.system", "os.exec", "os.posix_spawn", "os.spawn"}:
        raise RuntimeError("unregistered execution primitive")
    if event == "subprocess.Popen":
        executable, argv, cwd, env = args
        COUNTS["actual_local_fixture_children"] += 1
        if (COUNTS["actual_local_fixture_children"] > 0
                or Path(executable).resolve() != Path(sys.executable).resolve()
                or type(argv) is not list or len(argv) != 5
                or argv[1:3] != ["-u", "-c"]
                or not Path(argv[4]).is_relative_to(OUT)
                or Path(argv[4]).name != "code.py"
                or not Path(cwd).is_relative_to(OUT)):
            raise RuntimeError("unregistered local runner child")
sys.addaudithook(audit)

class FrozenFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, prefix):
        self.files = {Path(rel).stem: (ROOT / rel, pin["sha256"])
            for rel, pin in INDEX.items()
            if rel.startswith(prefix + "/") and rel.endswith(".py")
            and "/" not in rel[len(prefix) + 1:]}
    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.files:
            return importlib.util.spec_from_loader(fullname, self, origin=str(self.files[fullname][0]))
        return None
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        path, expected = self.files[module.__name__]
        module.__file__ = str(path)
        module.__package__ = ""
        exec(compile(checked_raw(path, expected), str(path), "exec"), module.__dict__)

@contextmanager
def frozen_modules(prefix):
    finder = FrozenFinder(prefix)
    names = set(finder.files)
    saved = {k: sys.modules[k] for k in names if k in sys.modules}
    for k in names: sys.modules.pop(k, None)
    sys.meta_path.insert(0, finder)
    try:
        yield lambda name: importlib.import_module(name)
    finally:
        sys.meta_path.remove(finder)
        for k in names: sys.modules.pop(k, None)
        sys.modules.update(saved)

with frozen_modules("original/colab") as load:
    OLD_RESOURCE = load("resource_profiles")
    OLD_ADAPTER = load("hepta_colab")
with frozen_modules("proposed/colab") as load:
    RESOURCE = load("resource_profiles")
    ADAPTER = load("hepta_colab")
    MANAGER = load("manage_colab")
    DISPATCHER = load("release_dispatcher")
    STAGE = load("stage_registered_runner")
    RUNNER = load("remote_runner")
with frozen_modules("original/router") as load:
    OLD_BASE = load("hepta_compute_base")
with frozen_modules("proposed/router") as load:
    BASE = load("hepta_compute_base")

# Execute the entire, unmodified proposed subclass AST with explicit offline
# constructor dependencies. We do not import production adoption discovery.
adoption_raw = checked_raw(ROOT / "proposed/router/hepta_compute_adoption.py",
                         INDEX["proposed/router/hepta_compute_adoption.py"]["sha256"])
adoption_tree = ast.parse(adoption_raw)
adoption_class = next(n for n in adoption_tree.body if isinstance(n, ast.ClassDef) and n.name == "Router")
ADOPTION_SCOPE = dict(base=BASE, Path=Path, stat=stat, time=time, os=os, re=__import__("re"),
    canonical=BASE.canonical, sha=BASE.digest, ROUTE="registered_completed_target_adoption",
    contextmanager=contextmanager,
    ExitStack=__import__("contextlib").ExitStack)
adoption_helper = next(n for n in adoption_tree.body if isinstance(n, ast.FunctionDef) and n.name == "extended_inputs_requested")
exec(compile(ast.Module(body=[adoption_helper, adoption_class], type_ignores=[]),
             str(ROOT / "proposed/router/hepta_compute_adoption.py"), "exec"), ADOPTION_SCOPE)
ADOPTION = ADOPTION_SCOPE["Router"]

def profile_kwargs(root):
    return dict(name="offline", session_name="offline-session", state_file=str(root / "state.json"),
                endpoint="offline-endpoint", kernel_id="offline-kernel", session_id="offline-session-id",
                expected_account_email="offline@example.invalid")

def new_intent(timeout=600):
    return dict(requested_provider="colab", timeout=timeout, **RESOURCE.router_fields(PRIVATE))

class FakeLauncher:
    """Only the provider boundary is replaced. It never opens a network socket."""
    def __init__(self, bad_stage=None, terminal=False, oversized=False):
        self.calls = []
        self.bad_stage, self.terminal, self.oversized = bad_stage, terminal, oversized
        self.contract = RESOURCE.contract(PRIVATE)
    def call(self, provider, account, args, timeout=90, **kw):
        COUNTS["provider_fixture_calls"] += 1
        self.calls.append(list(args))
        if args == ["manage", "account"]:
            return {"status": "authorized", "account_email": "offline@example.invalid"}
        c = copy.deepcopy(self.contract)
        kind = "other"
        if args[:2] == ["manage", "create"]:
            kind = "allocate"
            out = {"key": args[args.index("--key") + 1], "phase": "runtime_ready",
                   "owned_runtime": True, "runtime_submit_attempts": 1, "endpoint": "offline-endpoint"}
        elif "bind" in args:
            kind = "bind"
            out = {"phase": "bound", "profile_hash": "a" * 64,
                   "bound_resource_contract_sha256": c["sha256"]}
        elif "submit" in args:
            kind = "submit_local"
            out = {"job_id": "offline-job", "state": "queued"}
        elif args[:2] == ["manage", "reconcile"]:
            kind = "allocate"
            out = {"phase": "runtime_ready", "owned_runtime": True, "runtime_submit_attempts": 1,
                   "key": args[args.index("--key") + 1], "endpoint": "offline-endpoint"}
        elif "status" in args:
            out = {"job_id": "offline-job", "state": "succeeded" if self.terminal else "running",
                   "cloud_execution_stopped": self.terminal}
            if self.oversized:
                out["artifacts"] = {"blob.bin": {"size": (32 << 20) + 1, "sha256": "b" * 64}}
        elif "read" in args:
            return {"verified": True, "data_base64": "", "sha256": sha(b""),
                    "next_offset": 0, "eof": True}
        elif args[:3] == ["--provision-key", args[1], "run"] and "run" in args[3:]:
            kind = "run"
            out = {"job_id": "offline-job", "state": "running"}
        else:
            raise AssertionError("unexpected fake provider request: " + repr(args))
        if self.bad_stage == kind:
            c["limits"]["max_work_file_bytes"] -= 1
        out["resource_contract"] = c
        return out

def router(module, name, *, launcher=None, adoption=False):
    root = fresh(name)
    if adoption:
        obj = ADOPTION.__new__(ADOPTION)
        obj.home = root
        obj.store = BASE.Store(root / "state")
        obj.launcher = launcher or FakeLauncher()
    else:
        obj = module.Router(home=root, state=root / "state", launcher=launcher or FakeLauncher())
    def evaluate(**kwargs):
        return {"schema": "offline-provider-observation-fixture",
                "candidates": [{"provider": "colab", "account": "offline", "ready": True, "blockers": [],
                  "account_identity_sha256": module.account_identity("colab",
                    {"status": "authorized", "account_email": "offline@example.invalid"})}]}
    obj.evaluate = evaluate
    source = root / "source.py"
    put(source, b"# offline source fixture; never sent to a cloud\npass\n")
    return obj, source

class ContractTests(unittest.TestCase):
    def test_01_legacy_contract_bytes(self):
        for name, wall, artifact in (("legacy-600s-32m-v1", 600, 32 << 20),
                                     ("research-3600s-128m-v1", 3600, 128 << 20)):
            old, new = OLD_RESOURCE.contract(name), RESOURCE.contract(name)
            self.assertEqual(canonical(old), canonical(new))
            self.assertEqual(new["schema"], "hepta-colab-resource-v1")
            self.assertEqual(new["limits"], {"max_wall_seconds": wall,
                "max_artifact_bytes": artifact, "max_output_bytes": 8 << 20})
        self.assertEqual(RESOURCE.router_fields(None), {})
    def test_02_legacy_profile_fingerprint(self):
        root = fresh("legacy-profile")
        for wall, cap in ((600, 32 << 20), (3600, 128 << 20)):
            kw = profile_kwargs(root) | {"max_wall_seconds": wall, "max_artifact_bytes": cap}
            old, new = OLD_ADAPTER.Profile(**kw), ADAPTER.Profile(**kw)
            self.assertEqual(canonical(asdict(old)), canonical(new.record()))
            self.assertEqual(old.fingerprint, new.fingerprint)
            self.assertNotIn("resource_contract", new.record())
            self.assertEqual(RESOURCE.payload_fields(new), {})
    def test_03_explicit_profile_rejections(self):
        c = RESOURCE.contract(PRIVATE)
        self.assertEqual(c["schema"], "hepta-colab-resource-v2")
        self.assertEqual(c["limits"], {"max_wall_seconds": 600, "max_artifact_bytes": 33554432,
            "max_output_bytes": 8388608, "max_work_file_bytes": 1073741824})
        root = fresh("new-profile")
        new = ADAPTER.Profile(**profile_kwargs(root), resource_contract=c)
        self.assertEqual(new.record()["resource_contract"], c)
        self.assertEqual(RESOURCE.payload_fields(new)["max_work_file_bytes"], 1073741824)
        for path, wrong in (("schema", "hepta-colab-resource-v1"), ("name", "unknown"),
                            ("sha256", "0" * 64)):
            bad = copy.deepcopy(c); bad[path] = wrong
            with self.assertRaises(ADAPTER.IntegrityError):
                ADAPTER.Profile(**profile_kwargs(root), resource_contract=bad)
        for field, wrong in (("max_work_file_bytes", 1073741825), ("max_artifact_bytes", True),
                             ("max_wall_seconds", 601), ("max_output_bytes", 32 << 20)):
            bad = copy.deepcopy(c); bad["limits"][field] = wrong
            with self.assertRaises(RESOURCE.ResourceProfileError):
                RESOURCE.public_contract(bad)
        with self.assertRaises(ADAPTER.IntegrityError):
            ADAPTER.Profile(**profile_kwargs(root), resource_contract=c, max_artifact_bytes=128 << 20)
    def test_04_router_closed_contract(self):
        valid = new_intent()
        self.assertEqual(RESOURCE.router_contract(valid), RESOURCE.contract(PRIVATE))
        for provider, private_path, private_protocol in (("kaggle", None, False), (None, None, False),
                ("colab", "/not-read", False), ("colab", None, True)):
            with self.assertRaises(RESOURCE.ResourceProfileError):
                RESOURCE.validate_router_request(PRIVATE, provider, private_path, private_protocol)
        for name in ("legacy-600s-32m-v1", "research-3600s-128m-v1", "", "unknown", True):
            with self.assertRaises(RESOURCE.ResourceProfileError): RESOURCE.router_fields(name)
        for key in ("colab_resource_profile", "colab_resource_contract"):
            bad = dict(valid); bad.pop(key)
            with self.assertRaises(RESOURCE.ResourceProfileError): RESOURCE.router_contract(bad)
        for timeout in (0, 601, True):
            with self.assertRaises(RESOURCE.ResourceProfileError): RESOURCE.router_contract(new_intent(timeout))
        for key in ("private_input_manifest_sha256", "private_input_files",
                    "private_input_total_bytes", "colab_private_input_protocol"):
            with self.assertRaises(RESOURCE.ResourceProfileError):
                RESOURCE.router_contract(valid | {key: None})
    def test_05_default_plan_digest_unchanged(self):
        old, old_src = router(OLD_BASE, "old-default-plan")
        new, new_src = router(BASE, "new-default-plan")
        a = old.plan("default-key", old_src, provider="colab", account="offline", wall_seconds=600,
                     artifacts=["result.json"])
        b = new.plan("default-key", new_src, provider="colab", account="offline", wall_seconds=600,
                     artifacts=["result.json"])
        self.assertEqual(a["intent"], b["intent"])
        self.assertEqual(a["digest"], b["digest"])
        self.assertNotIn("colab_resource_profile", b["intent"])
        self.assertEqual(BASE.colab_allocation_arguments(b["intent"]), [])
    def test_06_new_plan_digest_and_same_key_conflict(self):
        obj, src = router(BASE, "explicit-plan")
        a = obj.plan("explicit-key", src, provider="colab", account="offline", wall_seconds=600,
                     artifacts=["result.json"], colab_resource_profile=PRIVATE)
        self.assertEqual(a["digest"], sha(BASE.canonical(a["intent"])))
        self.assertEqual(a["intent"]["colab_resource_contract"], RESOURCE.contract(PRIVATE))
        self.assertEqual(BASE.colab_allocation_arguments(a["intent"]), ["--resource-profile", PRIVATE])
        with self.assertRaises(BASE.RouterError):
            obj.plan("explicit-key", src, provider="colab", account="offline", wall_seconds=600,
                     artifacts=["result.json"])
        before = len(obj.launcher.calls)
        with self.assertRaises(BASE.RouterError):
            obj.plan("private-misuse", src, provider="colab", wall_seconds=60,
                     private_input_manifest="/never-read", colab_private_inputs_v1=True,
                     colab_resource_profile=PRIVATE)
        self.assertEqual(before, len(obj.launcher.calls))
    def test_07_adoption_normal_plan_carries_contract(self):
        obj, src = router(BASE, "adoption-normal-plan", adoption=True)
        a = obj.plan("adoption-public", src, provider="colab", account="offline",
                     wall_seconds=600, artifacts=["r"], colab_resource_profile=PRIVATE)
        self.assertEqual(a["digest"], sha(BASE.canonical(a["intent"])))
        self.assertEqual(a["intent"]["colab_resource_contract"], RESOURCE.contract(PRIVATE))
        self.assertNotIn("adoption", a)
        old_like = obj.plan("adoption-legacy", src, provider="colab", account="offline",
                            wall_seconds=600, artifacts=["r"])
        self.assertNotIn("colab_resource_profile", old_like["intent"])

    def test_08_manager_create_bind_preserves_contract(self):
        root = fresh("manager-bind")
        class Journal:
            def __init__(self):
                self.root = root; self.state_file = root / "state.json"
                self.data = {}; self.session_saves = 0
            def locked(self): return nullcontext()
            def load(self, key): return copy.deepcopy(self.data.get(key))
            def save(self, record): self.data[record["key"]] = copy.deepcopy(record)
            def records(self): return list(self.data.values())
            def save_session(self, record, assignment): self.session_saves += 1
        class Backend:
            account = {"account_email": "offline@example.invalid"}
            def __init__(self): self.assignments = 0; self.kernel_posts = 0
            def inventory(self):
                return {"assignments": {"status": "available", "runtimes": []},
                        "eligibility": {"status": "available", "runtime_specs": [
                            {"variant": "GPU", "accelerator": "T4", "shape": "STANDARD", "eligible": True}]}}
            def assign(self, notebook_hash, spec):
                self.assignments += 1
                return types.SimpleNamespace(endpoint="offline-endpoint")
            def jupyter(self, assignment, method, endpoint, body=None):
                if method == "GET": return []
                self.kernel_posts += 1
                return {}
        journal, backend = Journal(), Backend()
        manager = MANAGER.Manager(journal, backend)
        manager._assignment = lambda record: types.SimpleNamespace(endpoint=record["endpoint"])
        manager._reconcile = lambda record: MANAGER.public_record(record)
        def kernel(record, assignment):
            record.update(kernel_id="offline-kernel", server_session_id="offline-server-session",
                          owned_kernel=True, phase="kernel_ready")
            return True
        manager._observe_kernel = kernel
        receipt = manager.create("offline-bind", "gpu", "T4", resource_profile=PRIVATE)
        self.assertEqual(backend.assignments, 1)
        self.assertEqual(receipt["resource_contract"], RESOURCE.contract(PRIVATE))
        bound = manager.bind("offline-bind", root / "profile.json", jobs_state_dir=root / "jobs")
        actual = ADAPTER.Profile.load(root / "profile.json")
        self.assertEqual(bound["bound_resource_contract_sha256"], RESOURCE.contract(PRIVATE)["sha256"])
        self.assertEqual(actual.resource_contract, RESOURCE.contract(PRIVATE))
        self.assertEqual(actual.fingerprint, bound["profile_hash"])
        self.assertEqual(backend.kernel_posts, 1)
        RESOURCE.verify_profile(journal.load("offline-bind"), actual)
        manager.create("offline-bind", "gpu", "T4", resource_profile=PRIVATE)
        self.assertEqual(backend.assignments, 1)
        with self.assertRaises(MANAGER.BootstrapError):
            manager.create("offline-bind", "gpu", "T4")
        OBSERVATIONS["manager"] = {"fixture_assignments": backend.assignments,
            "fixture_kernel_posts": backend.kernel_posts, "actual_profile": actual.record()}
    def test_09_adapter_payload_and_private_guard(self):
        root = fresh("adapter-payload")
        profile = ADAPTER.Profile(**profile_kwargs(root), resource_contract=RESOURCE.contract(PRIVATE))
        ledger = ADAPTER.Ledger(root / "jobs")
        class Provider:
            def __init__(self, profile): self.payload = None; self.closed = 0
            def execute(self, job, wrapper, hook):
                COUNTS["adapter_fixture_execute_calls"] += 1
                tree = ast.parse(wrapper)
                self.payload = ast.literal_eval(tree.body[0].value)
                return []
            def read_bytes(self, path): raise FileNotFoundError("offline fixture has no provider receipt")
            def close(self): self.closed += 1
        provider = Provider(profile)
        engine = ADAPTER.Engine(profile, ledger, provider_factory=lambda _: provider)
        with self.assertRaises(Exception):
            engine.submit("private-denied", "pass\n", private_manifest="/never-read", private_context="/never-read")
        job = engine.submit("offline-payload", "pass\n", wall_seconds=5)
        result = engine.run(job["job_id"])
        p = provider.payload
        self.assertEqual(p["resource_contract"], RESOURCE.contract(PRIVATE))
        self.assertEqual(p["max_work_file_bytes"], 1 << 30)
        self.assertEqual(p["max_artifact_bytes"], 32 << 20)
        self.assertEqual(p["max_output_bytes"], 8 << 20)
        self.assertEqual(provider.closed, 1)
        self.assertEqual(result["submit_attempts"], 1)
        self.assertNotEqual(result["state"], "succeeded")
        self.assertEqual(job["resource_contract"], RESOURCE.contract(PRIVATE))
        self.assertEqual(RUNNER._hepta_validate_resources(p), RESOURCE.contract(PRIVATE))
        OBSERVATIONS["adapter_payload"] = {k: p[k] for k in
            ("wall_seconds", "max_work_file_bytes", "max_artifact_bytes", "max_output_bytes", "resource_contract")}
    def test_10_router_full_offline_effect_chain(self):
        launcher = FakeLauncher()
        obj, src = router(BASE, "router-full", launcher=launcher)
        planned = obj.plan("offline-complete", src, provider="colab", account="offline",
                           wall_seconds=600, colab_resource_profile=PRIVATE)
        result = obj.execute("offline-complete")
        self.assertEqual(result["digest"], planned["digest"])
        self.assertEqual(result["state"], "RUNNING")
        self.assertEqual(set(result["effects"]), {"allocate", "bind", "submit_local", "run"})
        self.assertTrue(all(x["status"] == "confirmed" for x in result["effects"].values()))
        creates = [a for a in launcher.calls if a[:2] == ["manage", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][-2:], ["--resource-profile", PRIVATE])
        self.assertEqual(result["receipts"]["bind"]["resource_contract"], RESOURCE.contract(PRIVATE))
        self.assertEqual(result["receipts"]["run"]["resource_contract"], RESOURCE.contract(PRIVATE))
        OBSERVATIONS["offline_router_chain"] = launcher.calls
    def test_11_mismatch_preserves_unknown_and_never_repeats_effect(self):
        for bad_stage in ("allocate", "bind"):
            launcher = FakeLauncher(bad_stage=bad_stage)
            obj, src = router(BASE, "router-mismatch-" + bad_stage, launcher=launcher)
            obj.plan("mismatch-" + bad_stage, src, provider="colab", account="offline",
                     wall_seconds=600, colab_resource_profile=PRIVATE)
            first = obj.execute("mismatch-" + bad_stage)
            self.assertEqual(first["state"], "RECONCILIATION_REQUIRED")
            self.assertEqual(first["effects"][bad_stage]["status"], "unknown")
            self.assertNotIn("submit_local", first["effects"])
            creates = len([a for a in launcher.calls if a[:2] == ["manage", "create"]])
            binds = len([a for a in launcher.calls if "bind" in a])
            again = obj.execute("mismatch-" + bad_stage)
            self.assertEqual(again["state"], "RECONCILIATION_REQUIRED")
            self.assertEqual(creates, len([a for a in launcher.calls if a[:2] == ["manage", "create"]]))
            self.assertEqual(binds, len([a for a in launcher.calls if "bind" in a]))
    def test_12_retained_per_file_and_aggregate_gates(self):
        obj, src = router(BASE, "retained-collection")
        record = obj.plan("retained", src, provider="colab", account="offline",
                          wall_seconds=600, colab_resource_profile=PRIVATE)
        directory = obj.store.job_dir("retained") / "outputs"
        directory.mkdir(mode=0o700)
        oversized = directory / "large"
        with oversized.open("xb") as f: f.truncate((32 << 20) + 1)
        record["outputs"] = {"directory": str(directory), "files": [
            {"path": str(oversized), "name": "large", "bytes": (32 << 20) + 1, "sha256": "b" * 64}], "logs": {}}
        with self.assertRaises(BASE.RouterError) as cm:
            obj.verify_retained_outputs(record, 64 << 20)
        self.assertEqual(cm.exception.code, "PUBLIC_ARTIFACT_FILE_LIMIT")
        entries = []
        for i in range(2):
            p = directory / ("small-" + str(i)); raw = b"ok"
            put(p, raw)
            entries.append({"path": str(p), "name": p.name, "bytes": 2, "sha256": sha(raw)})
        record["outputs"]["files"] = entries
        record["receipts"]["observation"] = {"state": "succeeded", "cloud_execution_stopped": True}
        with self.assertRaises(BASE.RouterError) as cm:
            obj.verify_retained_outputs(record, 3)
        self.assertEqual(cm.exception.code, "ARTIFACT_COLLECTION_LIMIT")
        self.assertEqual(obj.verify_retained_outputs(record, 4), directory)
    def test_13_collect_stops_before_oversized_fetch_or_release(self):
        launcher = FakeLauncher(terminal=True, oversized=True)
        obj, src = router(BASE, "collect-oversized", launcher=launcher)
        record = obj.plan("oversized", src, provider="colab", account="offline", wall_seconds=600,
                          artifacts=["blob.bin"], colab_resource_profile=PRIVATE)
        record.update(state="RUNNING", adapter_job_id="offline-job")
        record["effects"] = {"run": {"status": "confirmed", "at": BASE.now()}}
        obj.store.save(record)
        with self.assertRaises(BASE.RouterError) as cm:
            obj.collect("oversized", max_bytes=64 << 20)
        self.assertEqual(cm.exception.code, "PUBLIC_ARTIFACT_FILE_LIMIT")
        self.assertFalse(any("fetch" in a or "release" in a for a in launcher.calls))
    def test_14_release_registry_and_readonly_pairs(self):
        old = json.loads((ROOT / "review/ORIGINAL_RELEASE_MAP.private.json").read_bytes())
        candidate = json.loads((ROOT / "review/PROPOSED_RELEASE_MAP.private.json").read_bytes())
        releases, current, runners, control = DISPATCHER._routing_map(candidate)
        self.assertEqual(len(releases), 11)
        self.assertEqual(current, "public-ml-workfiles-v1")
        self.assertEqual(len(runners), 11)
        for key, item in old["job_registry"]["releases"].items():
            self.assertEqual(releases[key], item)
        self.assertEqual(control["files"]["release_dispatcher.py"],
                         old["control"]["files"]["release_dispatcher.py"])
        new_adapter = INDEX["proposed/colab/hepta_colab.py"]["sha256"]
        new_resource = INDEX["proposed/colab/resource_profiles.py"]["sha256"]
        self.assertEqual(STAGE.PROFILE_SOURCE_BY_ADAPTER[new_adapter], new_resource)
        for old_adapter in ("906eb5d98e44274c1f2638aa90203293cb11ffc63c919eee7be942ace716f594",
                            "309b2e4011a718a5f93be648963337045bce745121c5d6ecc3227bd9923ef259",
                            "0f6cd786bbe622fd3f45a9088cb5817cbaf098a6c19e296ebeebf31f65fb1417"):
            self.assertEqual(STAGE.PROFILE_SOURCE_BY_ADAPTER[old_adapter],
                             INDEX["original/colab/resource_profiles.py"]["sha256"])
        self.assertNotIn("0" * 64, STAGE.PROFILE_SOURCE_BY_ADAPTER)
        bad = copy.deepcopy(candidate)
        bad["control"]["base_job_release_sha256"] = "0" * 64
        with self.assertRaises(DISPATCHER.DispatchError): DISPATCHER._routing_map(bad)
    def test_15_remote_validation_before_claim(self):
        valid = dict(wall_seconds=5, max_artifact_bytes=32 << 20,
                     max_output_bytes=8 << 20, max_work_file_bytes=1 << 30,
                     resource_contract=RESOURCE.contract(PRIVATE))
        count = COUNTS["actual_local_fixture_children"]
        for delta in ({"wall_seconds": True}, {"wall_seconds": 601},
                      {"max_work_file_bytes": (1 << 30) + 1},
                      {"max_artifact_bytes": 128 << 20}, {"max_output_bytes": True},
                      {"resource_contract": None}, {"private_inputs": {}},
                      {"resource_contract": RESOURCE.contract(RESOURCE.LEGACY)}):
            with self.assertRaises(ValueError):
                RUNNER._hepta_validate_resources(valid | delta)
        for missing in ("resource_contract", "max_work_file_bytes"):
            bad = dict(valid); bad.pop(missing)
            with self.assertRaises(ValueError): RUNNER._hepta_validate_resources(bad)
        legacy = {k: valid[k] for k in ("wall_seconds", "max_artifact_bytes", "max_output_bytes")}
        self.assertIsNone(RUNNER._hepta_validate_resources(legacy))
        self.assertEqual(count, COUNTS["actual_local_fixture_children"])
    def run_local_runner(self, name, code, *, new=True, artifacts=("observation.json",)):
        root = OUT / name
        payload = {"job_id": name, "payload_sha256": "0" * 64, "endpoint": "offline-endpoint",
                   "kernel_id": "offline-kernel", "session_id": "offline-session",
                   "remote_dir": str(root), "code": code, "code_sha256": sha(code.encode()),
                   "wall_seconds": 5, "artifacts": list(artifacts),
                   "max_artifact_bytes": 32 << 20, "max_output_bytes": 8 << 20}
        if new: payload.update(resource_contract=RESOURCE.contract(PRIVATE), max_work_file_bytes=1 << 30)
        captured = io.StringIO()
        with redirect_stdout(captured):
            RUNNER._hepta_main(payload)
        put(root / "PARENT_CALL_OUTPUT.txt", captured.getvalue().encode())
        status = json.loads((root / "status.json").read_bytes())
        manifest = json.loads((root / "artifacts.json").read_bytes())
        self.assertTrue(status["cloud_execution_stopped"])
        self.assertFalse(status["cloud_process_group_alive"])
        self.assertEqual(status["artifact_manifest_sha256"], sha((root / "artifacts.json").read_bytes()))
        if new:
            self.assertEqual(status["resource_contract"], RESOURCE.contract(PRIVATE))
            self.assertEqual(manifest["resource_contract"], RESOURCE.contract(PRIVATE))
        else:
            self.assertNotIn("resource_contract", status)
            self.assertNotIn("resource_contract", manifest)
        OBSERVATIONS[name] = {"status": status, "manifest": manifest}
        return root, status, manifest
    def test_16_legacy_actual_32m_boundary(self):
        code = boundary_code(32 << 20)
        root, status, manifest = self.run_local_runner("legacy-actual-boundary", code, new=False)
        self.assertEqual(status["state"], "succeeded")
        result = json.loads((root / "work/observation.json").read_bytes())
        self.assertEqual(result["limits"], [32 << 20, 32 << 20])
        self.assertEqual(result["size_at_limit"], 32 << 20)
        self.assertEqual(result["over_limit_errno"], errno.EFBIG)
        OBSERVATIONS["legacy-boundary-observation"] = result
    def test_17_new_actual_1g_boundary(self):
        code = boundary_code(1 << 30)
        root, status, manifest = self.run_local_runner("ml-actual-boundary", code)
        self.assertEqual(status["state"], "succeeded")
        result = json.loads((root / "work/observation.json").read_bytes())
        self.assertEqual(result["limits"], [1 << 30, 1 << 30])
        self.assertEqual(result["size_at_limit"], 1 << 30)
        self.assertEqual(result["over_limit_errno"], errno.EFBIG)
        self.assertLess(result["allocated_bytes"], 1 << 20)
        OBSERVATIONS["ml-boundary-observation"] = result
    def test_18_large_work_rejected_as_artifact(self):
        code = ("from pathlib import Path\n"
                "with open('large.bin','xb') as f:\n"
                " f.seek(33554432); f.write(b'x')\n")
        root, status, manifest = self.run_local_runner("artifact-overlimit", code, artifacts=("large.bin",))
        self.assertEqual((root / "work/large.bin").stat().st_size, (32 << 20) + 1)
        self.assertEqual(status["exit_code"], 0)
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["reason"], "artifact_contract_failed")
        self.assertNotIn("large.bin", manifest["entries"])
        self.assertEqual(manifest["errors"], [{"artifact": "large.bin", "error": "ValueError"}])
    def test_19_short_lived_log_still_rejected(self):
        code = "import os\nos.lseek(1,8388608,os.SEEK_SET)\nos.write(1,b'x')\n"
        root, status, manifest = self.run_local_runner("log-overlimit", code, artifacts=())
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["reason"], "output_size_limit")
        self.assertEqual(manifest["entries"]["stdout"]["size"], (8 << 20) + 1)
    def test_20_terminal_identity_binds_resource_contract(self):
        root = fresh("identity")
        profile = ADAPTER.Profile(**profile_kwargs(root), resource_contract=RESOURCE.contract(PRIVATE))
        ledger = ADAPTER.Ledger(root / "jobs")
        job = ledger.submit(profile, "identity-only", "pass\n", (), 5)
        doc = ADAPTER.identity(job) | {"resource_contract": RESOURCE.contract(PRIVATE)}
        ADAPTER.check_identity(job, doc)
        for value in (None, RESOURCE.contract(RESOURCE.LEGACY)):
            with self.assertRaises(ADAPTER.IntegrityError):
                ADAPTER.check_identity(job, doc | {"resource_contract": value})
        bad = copy.deepcopy(doc); bad["resource_contract"]["limits"]["max_work_file_bytes"] += 1
        with self.assertRaises(ADAPTER.IntegrityError): ADAPTER.check_identity(job, bad)

def boundary_code(limit):
    return ("import errno,json,os,resource,signal\n"
            "signal.signal(signal.SIGXFSZ,signal.SIG_IGN)\n"
            "limits=resource.getrlimit(resource.RLIMIT_FSIZE)\n"
            "assert limits==(" + str(limit) + "," + str(limit) + ")\n"
            "f=open('sparse-work.bin','xb',buffering=0)\n"
            "f.seek(" + str(limit - 1) + "); assert f.write(b'x')==1\n"
            "st=os.fstat(f.fileno()); err=None\n"
            "try: f.write(b'y')\n"
            "except OSError as e: err=e.errno\n"
            "assert err==errno.EFBIG\n"
            "f.close()\n"
            "record={'limits':list(limits),'size_at_limit':st.st_size,"
            "'allocated_bytes':st.st_blocks*512,'over_limit_errno':err}\n"
            "os.unlink('sparse-work.bin')\n"
            "with open('observation.json','x') as o: json.dump(record,o,sort_keys=True)\n")

class RecordingResult(unittest.TextTestResult):
    def startTest(self, test):
        if time.monotonic() - START_WALL > 15:
            raise RuntimeError("qualification wall bound")
        self._current_start = time.monotonic()
        put(OUT / ("START_" + test._testMethodName + ".json"),
            {"test": test.id(), "at_monotonic": self._current_start})
        super().startTest(test)
    def stopTest(self, test):
        failed = any(t is test for t, _ in [*self.failures, *self.errors])
        record = {"test": test.id(), "passed": not failed,
                  "wall_seconds": time.monotonic() - self._current_start}
        RESULTS.append(record)
        put(OUT / ("END_" + test._testMethodName + ".json"), record)
        super().stopTest(test)

stream = io.StringIO()
suite = unittest.TestSuite(ContractTests(name) for name in (
    "test_08_manager_create_bind_preserves_contract",
    "test_13_collect_stops_before_oversized_fetch_or_release"))
# Keep the copied router namespace available for its real delayed imports.
with frozen_modules("proposed/router"):
    run = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordingResult).run(suite)
put(OUT / "UNITTEST_OUTPUT.txt", stream.getvalue().encode())
# Complete source pin readback is metadata, not another target execution.
for rel, item in INDEX.items(): checked_raw(ROOT / rel, item["sha256"])
checked_raw(Path(sys.executable).resolve(), INTERPRETER_SHA)
counts_ok = (COUNTS["network_attempts"] == 0 and COUNTS["actual_local_fixture_children"] == 0
             and COUNTS["adapter_fixture_execute_calls"] == 0 and len(RESULTS) == 2)
result = {"schema": "wsp-public-ml-offline-qualification-v1", "passed": run.wasSuccessful() and counts_ok,
          "tests_run": run.testsRun, "failures": len(run.failures), "errors": len(run.errors),
          "test_results": RESULTS, "counts": COUNTS, "counts_ok": counts_ok,
          "observations": OBSERVATIONS, "source_end_hashes_all_match": True,
          "installed_mutations": 0, "cloud_calls": 0, "scientific_or_model_calls": 0,
          "scope": "only the two previously blocked fixture cases; no local runner child and no provider qualification",
          "self_CPU_seconds": time.process_time() - START_CPU,
          "waited_children_rusage": {"user": resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
                                    "system": resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime},
          "wall_seconds": time.monotonic() - START_WALL}
pin = put(OUT / "RESULT.json", result)
print(json.dumps({k: result[k] for k in ("passed", "tests_run", "failures", "errors", "counts",
    "counts_ok", "source_end_hashes_all_match", "self_CPU_seconds", "waited_children_rusage", "wall_seconds")}
    | {"RESULT": pin}, sort_keys=True))
sys.exit(0 if result["passed"] else 2)
