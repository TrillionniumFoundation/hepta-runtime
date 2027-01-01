"""Finite Source controls for the four same-call source-scan changes.

Only exact, pinned function definitions are compiled from the product files.
Family/VM/native work is replaced by explicit recording edges. The original
contract, source hashing, request gates and pre/post custody functions are real.
The complete generated 1,214-member authority is checked independently once.
Synthetic mutation fixtures live outside the export; production SUPPORT is
never edited by this test module. This is not Native/cold qualification.
"""
from __future__ import annotations
import ast
from contextlib import ExitStack
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

# SOURCE_ROOT and SOURCE_MAP_PATH are injected by the fixed parent launcher.
SOURCE_PINS = {
    "tools/hia_selfhost_references.py": {
        "bytes": 8765,
        "sha256": "c5e53599ea0870d5f762b725765702bcff09d0330daf3bdee4dc07b48557422a",
        "git_blob": "ddbe88b839fdc1bdc49be2d041413cf314ea3ba7"
    },
    "tools/qualify_hia_selfhost.py": {
        "bytes": 63884,
        "sha256": "098d803e8b3a7f0c7b1c783cabcd7edc12ecf6e231b9bbac295d64e3b8f7ee03",
        "git_blob": "219d5b9b0c0f958074acd6aab044ffb5002fc592"
    },
    "tools/hia_selfhost_keyword_names.py": {
        "bytes": 19049,
        "sha256": "2b21bf991b2fd62e9def13a538bdfd01a5cf48c57374457981edf50890e5a733",
        "git_blob": "64abc607fdcabdffe7481380a59efccad3f945ff"
    },
    "tools/hia_selfhost_keyword_delivery_cases.py": {
        "bytes": 18876,
        "sha256": "e48e84fb894e66b1ff714df89c08042887ee92e616b465e11537bb8598d94171",
        "git_blob": "abd7efdfbfaec132461db748248e2da21a7004b4"
    },
    "tools/hia_selfhost_contract.py": {
        "bytes": 169183,
        "sha256": "55a49cbfbad0845b0efb1a8e2b84705d9e8f0be2d9890cc33b71e9143a03f57b",
        "git_blob": "ef731daaaa24046bf8d99352c841c4f2558defba"
    },
    "tools/build_hia_selfhost_keyword_bundle.py": {
        "bytes": 10008,
        "sha256": "ba3d2aafe0e222fa9de39ed64523fb38dadc0fae95b0cccde78d6c823c687a71",
        "git_blob": "93e83485ecf113ef7acce6cebab2aa5bd5b866a0"
    },
    "tools/hia_selfhost_limits.py": {
        "bytes": 1853,
        "sha256": "e232997b64253b8f8150785b8947f78d91dfe93a0b41537edc54eaeede52a055",
        "git_blob": "5705a617e63d0e5f65766ab85b7588f7b9b73d66"
    }
}
AUTHORITY_PATHS_SHA256 = "bcc7cdc79defcd7f61f83e09d7da09702f63649915d43bd8bb03cabad068edd3"
CONTRACT_PATH = "docs/HIA_SELFHOST_CORE_SUPPORT.json"
MODELS = {}
TREES = {}
BLOCKED_EFFECTS = []


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def reject_effect(event, args):
    if (event.startswith("subprocess.") or event in {
            "os.system", "os.fork", "os.forkpty", "os.posix_spawn", "os.exec",
            "socket.connect", "socket.bind", "ctypes.dlopen", "ctypes.dlsym",
            "ctypes.call_function"}):
        BLOCKED_EFFECTS.append(event)
        raise RuntimeError("Source-only effect forbidden: " + event)


def constant(path, name):
    nodes = [n for n in TREES[path].body if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
    if len(nodes) != 1:
        raise ValueError("one exact constant required: " + name)
    return ast.literal_eval(nodes[0].value)


def functions(path, names, root, extra=None):
    available = {n.name: n for n in TREES[path].body if isinstance(n, ast.FunctionDef)}
    if any(n not in available or available[n].decorator_list for n in names):
        raise ValueError("closed undecorated function selection differs")
    module = ModuleType("frozen_" + path.replace("/", "_").replace(".", "_"))
    module.__dict__.update({
        "ROOT": root, "Path": Path, "sha256": hashlib.sha256, "json": json,
        "os": os, "sys": sys, "time": time, "importlib": importlib,
        "CONTRACT_PATH": CONTRACT_PATH,
    })
    module.__dict__.update(extra or {})
    tree = ast.Module(body=[available[n] for n in names], type_ignores=[])
    exec(compile(tree, str(SOURCE_ROOT / path), "exec", dont_inherit=True), module.__dict__)
    return module


def contract_model(root, declared=None):
    p = "tools/hia_selfhost_contract.py"
    extra = {**MODELS["limits"], "PROFILE": constant(p, "PROFILE"),
             "SOURCE_FILES": constant(p, "SOURCE_FILES") if declared is None else declared}
    return functions(p, ("file_digests", "support_contract", "validate_contract"), root, extra)


class Fixture:
    """Small data fixture; all original validation functions remain intact."""
    declared = ("fixture/source.txt", "fixture/sample.txt", "fixture/initializer.txt",
                "fixture/semantic.txt", "fixture/packer.txt")
    components = {"initializer": "fixture/initializer.txt",
                  "semantic": "fixture/semantic.txt", "packer": "fixture/packer.txt"}

    def __enter__(self):
        self.stack = ExitStack()
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(
            prefix="hia-scan-source-fixture-"))).resolve()
        for path, raw in {
            "fixture/source.txt": b"registered source A\n",
            "fixture/sample.txt": b"sample bytes\n",
            "fixture/initializer.txt": b"initializer source\n",
            "fixture/semantic.txt": b"semantic source\n",
            "fixture/packer.txt": b"packer source\n",
            "hepta/fixture_seed.py": b"VALUE = 7\n",
        }.items():
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        (self.root / "docs").mkdir()
        (self.root / "inputs").mkdir()
        (self.root / "output").mkdir()
        self.contract = contract_model(self.root, self.declared)
        self.actual_files = self.contract.file_digests
        self.actual_validate = self.contract.validate_contract
        self.scans = 0
        self.validations = 0
        self.edge_calls = 0
        self.callback = lambda: None
        self.contract.file_digests = self.files
        self.refresh_support()
        self.scans = 0
        self.validations = 0
        common = {"validate_contract": self.validate, "file_digests": self.files}
        p = "tools/hia_selfhost_references.py"
        self.refs = functions(p, ("profile_schema", "digest", "snapshot", "validate_envelope", "produce"),
                              self.root, {**common, **{k: constant(p, k) for k in
                              ("BUILDERS", "SCHEMA", "CLASSIC", "KEYWORD_MODULES", "KEYWORD_SCHEMA")}})
        # Match the exact source declaration before copying its two named constants.
        profile_nodes = [n for n in TREES[p].body if isinstance(n, ast.Assign)
                         and any(isinstance(t, ast.Name) and t.id == "PROFILES" for t in n.targets)]
        expected_profiles = ast.parse("PROFILES = (CLASSIC, KEYWORD_MODULES)").body[0]
        if (len(profile_nodes) != 1 or
                ast.dump(profile_nodes[0], include_attributes=False) !=
                ast.dump(expected_profiles, include_attributes=False)):
            raise ValueError("the fixed reference profile declaration differs")
        self.refs.PROFILES = (self.refs.CLASSIC, self.refs.KEYWORD_MODULES)
        self.refs.importlib = SimpleNamespace(import_module=self.reference_module)
        p = "tools/qualify_hia_selfhost.py"
        self.native = functions(p, ("digest", "source_manifest", "_read_phase_inputs",
                                   "_phase_manifest_digest", "qualification_phase"),
                                self.root, {**common, **{k: constant(p, k) for k in
                                ("QUALIFICATION_FAMILIES", "PHASE_REFERENCE_FILES")},
                                "NATIVE_OBSERVER": None,
                                "SAMPLE": self.root / "fixture/sample.txt"})
        self.native.mutate_compiler = lambda raw: raw + b"modified\n"
        p = "tools/build_hia_selfhost_keyword_bundle.py"
        self.bundle = functions(p, ("digest", "current_sources"), self.root,
                                {"validate_contract": self.validate})
        p = "tools/hia_selfhost_keyword_names.py"
        self.names = functions(p, ("digest", "ordinary_reference", "qualification_phase"),
                              self.root, {"native": self.native,
                              "SOURCE_PATHS": self.components,
                              "current_sources": self.bundle.current_sources,
                              **{k: constant(p, k) for k in
                                 ("REQUEST_SCHEMA", "REPORT_SCHEMA", "REFERENCE_SCHEMA")}})
        self.names.qualify = self.names_edge
        p = "tools/hia_selfhost_keyword_delivery_cases.py"
        self.delivery = functions(p, ("digest", "_validate_phase_pins", "qualification_phase"),
                                 self.root, {"native": self.native,
                                 "SOURCE_PATHS": self.components,
                                 "current_sources": self.bundle.current_sources,
                                 "inspect_bundle": lambda *a: {"mock_structure_edge": True},
                                 **{k: constant(p, k) for k in ("REQUEST_SCHEMA", "REPORT_SCHEMA")}})
        self.delivery.qualify_elf = self.delivery_edge
        self.delivery.qualify_cli = self.delivery_edge
        package = ModuleType("tools")
        package.__path__ = []
        package.qualify_hia_selfhost = self.native
        selected = ModuleType("tools.hia_selfhost_select")
        selected.qualify_select = self.classic_edge
        self.stack.enter_context(mock.patch.dict(sys.modules, {
            "tools": package, "tools.qualify_hia_selfhost": self.native,
            "tools.hia_selfhost_select": selected,
        }))
        return self

    def __exit__(self, *args):
        return self.stack.__exit__(*args)

    def files(self, root=None):
        self.scans += 1
        return self.actual_files(self.root if root is None else root)

    def validate(self):
        self.validations += 1
        return self.actual_validate(self.root)

    def refresh_support(self):
        # This is the real pure contract constructor on the synthetic fixture,
        # never production SUPPORT or a qualification receipt.
        raw = json.dumps(self.contract.support_contract(self.root), sort_keys=True, indent=2).encode() + b"\n"
        (self.root / CONTRACT_PATH).write_bytes(raw)

    def manifest(self):
        names = sorted((*self.declared, "hepta/fixture_seed.py"))
        return {**{n: hashlib.sha256((self.root / n).read_bytes()).hexdigest() for n in names},
                CONTRACT_PATH: hashlib.sha256((self.root / CONTRACT_PATH).read_bytes()).hexdigest()}

    def identity(self):
        return hashlib.sha256(wire(self.manifest())).hexdigest()

    def reference_module(self, name):
        if name != self.refs.BUILDERS["exports"][0]:
            raise ValueError("unexpected reference import edge")
        return SimpleNamespace(independent_reference=self.reference_edge)

    def reference_edge(self):
        self.edge_calls += 1
        self.callback()
        return {"independent_fixture": [3, 1, 4], "native": False}

    def classic_edge(self, directory, compilers, checks, reference):
        self.edge_calls += 1
        self.callback()
        checks["recording_family_edge"] = True
        return [{"source_only": True}]

    def names_edge(self, directory, compiler, components, checks, ordinary, reference, label):
        self.edge_calls += 1
        self.callback()
        checks["recording_names_edge"] = True
        return [{"source_only": True}]

    def delivery_edge(self, directory, label, compiler, images, sources, checks):
        self.edge_calls += 1
        self.callback()
        checks["recording_delivery_edge"] = True
        return [{"source_only": True}]

    def inputs(self, values, prefix):
        out = {}
        for name, raw in values.items():
            target = self.root / "inputs" / (prefix + "-" + name + ".raw")
            target.write_bytes(raw)
            out[name] = {"path": str(target), "sha256": hashlib.sha256(raw).hexdigest()}
        return out

    def request(self, kind):
        originals = {k: (self.root / p).read_bytes() for k, p in self.components.items()}
        images = self.inputs({k: (k + "-unexecuted-image").encode() for k in self.components}, "image")
        common = {"native_observer": b"unexecuted observer", "compiler": b"unexecuted compiler",
                  "source": (self.root / "fixture/source.txt").read_bytes(),
                  "sample": (self.root / "fixture/sample.txt").read_bytes(),
                  "modified_source": b"modified source"}
        request = {"compiler_label": "original", "directory": str(self.root / "output"),
                   "source_manifest_sha256": self.identity()}
        if kind == "classic":
            common["reference"] = b'{"recording":true}'
            request.update(schema="hepta.hia.selfhost-phase-request.v1", family="select",
                           inputs=self.inputs(common, kind))
        elif kind == "names":
            ordinary = {"cases": [{"id": "ordinary-a"}], "refusals": [{"id": "refusal-a"}],
                        "equal_hash_control": {"left": 1, "right": 1}}
            ordinary_raw = wire(ordinary)
            refs = {k: {"canonical_source_sha256": hashlib.sha256(raw).hexdigest()}
                    for k, raw in {**originals, "semantic": common["source"]}.items()}
            ref = {"schema": self.names.REFERENCE_SCHEMA, "before_B1": True,
                   "ordinary_reference_sha256": hashlib.sha256(ordinary_raw).hexdigest(),
                   "ordinary": ordinary, "components": {"original": refs, "modified": refs}}
            common.update(reference=wire(ref), ordinary_reference=ordinary_raw)
            request.update(schema=self.names.REQUEST_SCHEMA, family="names",
                           inputs=self.inputs(common, kind), component_images=images)
        elif kind == "delivery":
            values = {"native_observer": common["native_observer"], "compiler": common["compiler"],
                      **{"source_" + k: v for k, v in originals.items()},
                      "modified_semantic_source": self.native.mutate_compiler(originals["semantic"]),
                      "sample": common["sample"], "sample_image": b"unexecuted sample image"}
            request.update(schema=self.delivery.REQUEST_SCHEMA, family="elf",
                           inputs=self.inputs(values, kind), component_images=images)
        else:
            raise ValueError("unknown controlled phase")
        target = self.root / ("request-" + kind + ".json")
        target.write_bytes(wire(request))
        return target, request

    def phase(self, kind, path):
        return {"classic": self.native, "names": self.names, "delivery": self.delivery}[kind].qualification_phase(path)

    def alter_source(self):
        (self.root / "fixture/source.txt").write_bytes(b"registered source CHANGED\n")

    def alter_support(self):
        target = self.root / CONTRACT_PATH
        data = json.loads(target.read_bytes())
        data["claims"]["support_declaration_is_execution_evidence"] = True
        target.write_bytes(wire(data))


class FreshSourceScanReuseSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
            raise ValueError("isolated bytecode-free Source child required")
        if SOURCE_ROOT.resolve(strict=True) != SOURCE_ROOT:
            raise ValueError("source root must be canonical")
        rows = json.loads(SOURCE_MAP_PATH.read_bytes())["files"]
        by_path = {row["path"]: row for row in rows}
        for path, expected in SOURCE_PINS.items():
            raw = (SOURCE_ROOT / path).read_bytes()
            if pin(raw) != expected or any(by_path[path][k] != v for k, v in expected.items()):
                raise ValueError("exact function source/map pin differs: " + path)
            TREES[path] = ast.parse(raw, filename=str(SOURCE_ROOT / path))
        limit_tree = TREES["tools/hia_selfhost_limits.py"]
        assigns = [n for n in limit_tree.body if isinstance(n, ast.Assign)]
        allowed = (ast.Module, ast.Assign, ast.Name, ast.Store, ast.Load, ast.BinOp,
                   ast.Add, ast.Mult, ast.LShift, ast.Constant)
        closed = ast.Module(body=assigns, type_ignores=[])
        if any(not isinstance(n, allowed) for n in ast.walk(closed)):
            raise ValueError("closed numeric limit expressions differ")
        limits = {}
        exec(compile(closed, str(SOURCE_ROOT / "tools/hia_selfhost_limits.py"), "exec"), limits)
        MODELS["limits"] = {k: v for k, v in limits.items() if not k.startswith("__")}
        if any(type(v) is not int for v in MODELS["limits"].values()):
            raise ValueError("numeric limit value differs")
        sys.addaudithook(reject_effect)
        print("HIA_SCAN_SOURCE_CONTROL_V1 " + json.dumps({
            "scope": "exact pinned functions with recording family/native edges",
            "source_pins": SOURCE_PINS, "authority_members": 1214,
            "production_SUPPORT_modified_by_tests": False, "Native_execution": False,
        }, sort_keys=True), flush=True)

    @classmethod
    def tearDownClass(cls):
        if BLOCKED_EFFECTS:
            raise AssertionError("unexpected effect attempts: " + repr(BLOCKED_EFFECTS))
        for path, expected in SOURCE_PINS.items():
            if pin((SOURCE_ROOT / path).read_bytes()) != expected:
                raise ValueError("function source changed during Source controls")
        print("HIA_SCAN_SOURCE_CONTROL_V1 " + json.dumps({
            "final_source_pins_equal": True, "blocked_effects": BLOCKED_EFFECTS,
            "Native_execution": False,
        }, sort_keys=True), flush=True)

    def test_complete_actual_authority_and_generated_support_match(self):
        c = contract_model(SOURCE_ROOT)
        members = sorted(set(c.SOURCE_FILES) | {
            p.relative_to(SOURCE_ROOT).as_posix() for p in (SOURCE_ROOT / "hepta").rglob("*.py")})
        self.assertEqual(len(members), 1214)
        self.assertEqual(hashlib.sha256(json.dumps(members, separators=(",", ":")).encode()).hexdigest(),
                         AUTHORITY_PATHS_SHA256)
        observed = {p: hashlib.sha256((SOURCE_ROOT / p).read_bytes()).hexdigest() for p in members}
        declared = c.validate_contract(SOURCE_ROOT)
        self.assertEqual(declared["source_identity"]["files"], observed)
        self.assertTrue(set(SOURCE_PINS) <= set(members))

    def test_reference_returns_complete_original_identity_with_two_fresh_checks(self):
        with Fixture() as f:
            expected = f.identity()
            row = f.refs.produce("exports")
            self.assertEqual(row["source_manifest_sha256"], expected)
            self.assertEqual(row["reference"], {"independent_fixture": [3, 1, 4], "native": False})
            self.assertEqual(row["reference_sha256"], hashlib.sha256(wire(row["reference"])).hexdigest())
            self.assertEqual((f.validations, f.scans, f.edge_calls), (2, 2, 1))
            self.assertIs(f.refs.validate_envelope(row, "exports", expected), row["reference"])
            self.assertTrue(row["before_B0"])

    def test_reference_refuses_mutation_and_preserves_builder_first_cause(self):
        for mode in ("source", "support", "source-and-support", "builder-failure"):
            with self.subTest(mode=mode), Fixture() as f:
                def change():
                    if mode == "source":
                        f.alter_source()
                    elif mode == "support":
                        f.alter_support()
                    elif mode == "source-and-support":
                        f.alter_source()
                        f.refresh_support()
                    else:
                        f.alter_source()
                        raise RuntimeError("controlled original builder failure")
                f.callback = change
                expected = ("independent reference source changed during execution"
                            if mode == "source-and-support" else
                            "controlled original builder failure" if mode == "builder-failure" else
                            "Selfhost-Core support contract differs from the current source closure")
                with self.assertRaisesRegex((ValueError, RuntimeError), expected):
                    f.refs.produce("exports")
                self.assertEqual(f.edge_calls, 1)
                self.assertEqual(f.validations, 1 if mode == "builder-failure" else 2)
        for mode in ("source", "support"):
            with self.subTest(before=mode), Fixture() as f:
                getattr(f, "alter_" + mode)()
                with self.assertRaisesRegex(ValueError, "support contract differs"):
                    f.refs.produce("exports")
                self.assertEqual(f.edge_calls, 0)

    def _phase_cases(self, kind):
        modes = ("ok", "request-digest", "source-before", "input-before", "source-after", "input-after")
        if kind != "classic":
            modes += ("component-after",)
        for mode in modes:
            with self.subTest(kind=kind, mode=mode), Fixture() as f:
                path, request = f.request(kind)
                if mode == "request-digest":
                    request["source_manifest_sha256"] = "0" * 64
                    path.write_bytes(wire(request))
                elif mode == "source-before":
                    f.alter_source()
                elif mode == "input-before":
                    Path(request["inputs"]["compiler"]["path"]).write_bytes(b"changed compiler input")
                elif mode == "source-after":
                    f.callback = f.alter_source
                elif mode == "input-after":
                    f.callback = lambda: Path(request["inputs"]["compiler"]["path"]).write_bytes(b"changed compiler input")
                elif mode == "component-after":
                    f.callback = lambda: Path(request["component_images"]["packer"]["path"]).write_bytes(b"changed component")
                if mode == "ok":
                    row = f.phase(kind, path)
                    self.assertEqual(row["status"], "PASS")
                    self.assertEqual(row["source_manifest_sha256"], request["source_manifest_sha256"])
                    self.assertEqual(row["input_sha256"], {k: v["sha256"] for k, v in request["inputs"].items()})
                    self.assertEqual(f.edge_calls, 1)
                    self.assertEqual(f.scans, 2)
                    self.assertEqual(f.validations, 1 if kind == "classic" else 2)
                else:
                    expected = ("source identity differs" if mode == "request-digest" else
                                "support contract differs" if mode == "source-before" or
                                (mode == "source-after" and kind != "classic") else
                                "qualification phase source changed" if mode == "source-after" else
                                "qualification phase input changed")
                    with self.assertRaisesRegex(ValueError, expected):
                        f.phase(kind, path)
                    self.assertEqual(f.edge_calls, 0 if mode in
                                     ("request-digest", "source-before", "input-before") else 1)

    def test_classic_phase_checks_before_and_after_source_and_input_custody(self):
        self._phase_cases("classic")

    def test_keyword_names_retains_current_source_and_component_custody(self):
        self._phase_cases("names")

    def test_keyword_delivery_retains_current_source_and_all_input_custody(self):
        self._phase_cases("delivery")

    def test_each_call_revalidates_without_cached_authority(self):
        with Fixture() as f:
            first = f.refs.produce("exports")
            f.alter_source()
            f.refresh_support()
            second = f.refs.produce("exports")
            self.assertNotEqual(first["source_manifest_sha256"], second["source_manifest_sha256"])
            self.assertEqual(second["source_manifest_sha256"], f.identity())
            self.assertEqual((f.validations, f.edge_calls), (4, 2))
            a = f.bundle.current_sources()
            f.alter_support()
            with self.assertRaisesRegex(ValueError, "support contract differs"):
                f.bundle.current_sources()
            self.assertIsInstance(a, dict)

    def test_invalid_requests_fail_before_source_or_family_work(self):
        with Fixture() as f:
            for family, profile in (("missing", f.refs.CLASSIC), ("exports", "unknown")):
                with self.subTest(family=family, profile=profile):
                    with self.assertRaisesRegex(ValueError, "unknown independent reference"):
                        f.refs.produce(family, profile)
            self.assertEqual((f.validations, f.edge_calls), (0, 0))
        for kind in ("classic", "names", "delivery"):
            for mode in ("schema", "inventory"):
                with self.subTest(kind=kind, mode=mode), Fixture() as f:
                    path, request = f.request(kind)
                    if mode == "schema":
                        request["schema"] = "unrecognized-request"
                    else:
                        del request["inputs"]["compiler"]
                    path.write_bytes(wire(request))
                    with self.assertRaisesRegex(ValueError, "unknown .*request|input inventory differs"):
                        f.phase(kind, path)
                    self.assertEqual((f.validations, f.edge_calls), (0, 0))
