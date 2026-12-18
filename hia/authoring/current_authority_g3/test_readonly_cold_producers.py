"""Strict data fixtures for the offline producer reader; no native execution."""
from __future__ import annotations
import ast
import builtins
import copy
import ctypes
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import tempfile
import stat
import subprocess
import sys
import threading
import unittest

HERE = Path(__file__).resolve().parent
SOURCE = Path(os.environ.get("HIA_READONLY_SOURCE_ROOT", str(HERE.parents[1])))


def load(name, path):
    raw = path.read_bytes()
    spec = importlib.util.spec_from_loader(name, loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


capsule = load("_test_readonly_capsule", HERE / "readonly_capsule.py")
reader = load("_test_readonly_cold_producers", HERE / "readonly_cold_producers.py")
pin, encode = reader.pin, reader.encode


class ColdFixture:
    """Internally consistent borrowed-output data, expressly not a native run."""
    def __init__(self, root):
        self.root = Path(root)
        self.origin = self.root / "origin"
        self.runtime, self.hepta = self.origin / "runtime/hia", self.origin / "hepta"
        self.product = self.origin / "product"
        self.records = {}
        self.rt = {"commit": "1" * 40, "tree": "2" * 40}
        self.ht = {"commit": "3" * 40, "tree": "4" * 40}
        public = self.write(self.runtime / "scripts/public_current_member_compiler.py",
                            (SOURCE / "scripts/public_current_member_compiler.py").read_bytes())
        self.paired = (SOURCE / "scripts/public_current_paired_audit.py").read_bytes()
        paired = self.write(self.runtime / "scripts/public_current_paired_audit.py", self.paired)
        self.binding = {"schema": "hepta.runtime.public-source-closure.v2", "sources": {
            "scripts/public_current_member_compiler.py": pin(public),
            "scripts/public_current_paired_audit.py": pin(paired)}}
        self.write(self.runtime / "native/runtime_mcp_sources.json", encode(self.binding))
        self.runner = self.write(self.hepta / "tools/hia_selfhost_child.py", b"# data fixture runner, never executed\n")
        self.compiler = self.write(self.origin / "cold/compiler.image.bin", b"fixture compiler bytes, never executed")
        self.profile = {"schema": "hepta.runtime.public-hia-service-compiler.v2",
            "mode": "cold-b3-and-recursive-bool-g3.v1", "source_commit": self.ht["commit"],
            "source_tree": self.ht["tree"], "compiler": pin(self.compiler)}
        self.write(self.runtime / "native/compiler.json", encode(self.profile))
        self.custody = {"schema": "hepta.runtime.current-service-compiler-custody.v2",
            "mode": self.profile["mode"], "source_identity": self.ht,
            "source_manifest": {"tools/hia_selfhost_child.py": pin(self.runner)},
            "whole_public_runtime_qualified": False, "production_activated": False,
            "cold_compiler": {"image": self.record(self.origin / "cold/compiler.image.bin")}}
        self.write(self.origin / "COMPILER_CUSTODY.json", encode(self.custody))
        self.descriptor = {"schema": "hepta.runtime.current-service-compiler-bootstrap.v2",
            "record": str(self.origin / "COMPILER_CUSTODY.json"),
            "pin": pin(encode(self.custody))}
        self.source, self.image = b"fixture HIA source, never compiled\n", b"fixture image, never mapped"
        output = self.image + bytes([0xa5]) * ((1 << 20) - len(self.image))
        for name, raw in {"source.hepta": self.source, "module.input.bin": self.source,
                          "module.image.bin": self.image, "module.output.bin": output,
                          "module.stderr.log": b""}.items():
            self.write(self.product / name, raw)
        self.request = {"format": "flat-x86-64", "image": str(self.origin / "cold/compiler.image.bin"),
            "image_sha256": pin(self.compiler)["sha256"], "source": str(self.product / "module.input.bin"),
            "source_sha256": pin(self.source)["sha256"], "capacity": 1 << 20,
            "workspace_size": 1 << 20, "workspace_fill": 0, "output": str(self.product / "module.output.bin")}
        self.write(self.product / "module.request.json", encode(self.request))
        child = {"status": "returned", "result_u64": len(self.image), "abi_status": 0,
            "return_encoding": "zero-extended-u32", "core_u32": len(self.image),
            "source_sha256": pin(self.source)["sha256"], "image_sha256": pin(self.compiler)["sha256"],
            "output_sha256": pin(output)["sha256"], "source_unchanged": True, "output_unchanged": False,
            "workspace_header": {str(i): 0 for i in (0,8,16,24,40,48,56,64,72,80,88,96,104,112,224,248,1024)},
            "native_elapsed_ns": 1, "forbidden_compiler_modules_loaded": [],
            "loader_operations": "copy; sealed shared loader or RW-to-RX mmap; fixed ABI call",
            "limits": {"cpu_seconds": 10, "address_bytes": 256 << 20, "core_dumpable": False,
                       "stack_bytes": 8 << 20, "output_capacity": 1 << 20, "workspace_bytes": 1 << 20}}
        self.write(self.product / "module.stdout.log", encode(child))
        receipt = {**child, "case": "module", "input_sha256": pin(self.source)["sha256"],
            "input_bytes": len(self.source), "artifact_sha256": pin(self.compiler)["sha256"],
            "format": "flat-x86-64", "runner_sha256": pin(self.runner)["sha256"], "wall_elapsed_ns": 2,
            "produced_image": str(self.product / "module.image.bin"), "produced_bytes": len(self.image),
            "produced_sha256": pin(self.image)["sha256"]}
        self.write(self.product / "module.receipt.json", encode(receipt))
        constants = {}
        for node in ast.parse(public).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("CURRENT_QUALIFICATION", "ABI", "BUFFER_PROFILES"):
                    constants[node.targets[0].id] = eval(compile(ast.Expression(node.value),
                        "<fixture-original-constant>", "eval", dont_inherit=True), {"__builtins__": {}})
        self.manifest = {"schema": "hepta.runtime.native-module.v2", "name": "fixture",
            "abi": constants["ABI"], "target": "linux-x86_64", "qualification": constants["CURRENT_QUALIFICATION"],
            "standalone": None, "entry_offset": 0, "compiler_commit": self.ht["commit"],
            "compiler_custody": self.descriptor, "compiler_custody_sha256": self.descriptor["pin"]["sha256"],
            "source": "source.hepta", "source_sha256": pin(self.source)["sha256"],
            "image": "module.image.bin", "image_sha256": pin(self.image)["sha256"],
            "buffer_profile": "history.v1", "producer_path": "cold-b3",
            "producer_receipts": {"compilation": self.record(self.product / "module.receipt.json")}}
        self.manifest.update(zip(("input_capacity", "output_capacity", "workspace_capacity"),
                                 constants["BUFFER_PROFILES"]["history.v1"]))
        self.write(self.product / "manifest.json", encode(self.manifest))
        route = {"producer_path": "cold-b3", "data_fixture_only": True}
        self.write(self.product / "ROUTE.json", encode(route))
        self.write(self.product / "build.json", encode({"compiler_dependency": {**self.ht,
            "admission": self.descriptor["pin"], "compiler_custody_sha256": self.descriptor["pin"]["sha256"],
            "mode": self.profile["mode"]}, "route": route, "producer_receipts": self.manifest["producer_receipts"],
            "target_executed": False, "whole_runtime_replaced": False}))
        self.selection = {"schema": "hia.readonly-captured-cold-products.v1", "runtime_root": str(self.runtime),
            "runtime_source": self.rt, "hepta_root": str(self.hepta), "hepta_source": self.ht,
            "runtime_binding": self.record(self.runtime / "native/runtime_mcp_sources.json"),
            "compiler_profile": self.record(self.runtime / "native/compiler.json"),
            "compiler_custody": self.descriptor, "live_complete_lineage_admitted_by_collector": True,
            "offline_execution_authority": False, "qualification_is_synthetic_data_fixture": True}
        self.selection["complete_producer_directories"] = {str(self.product): {
            str(path.relative_to(self.product)): pin(raw) for path,raw in self.records.items()
            if path.is_relative_to(self.product)}}
        self.collector = capsule.Collector(self.root / "capsule")
        self.aliases = {}
        for source in sorted(self.records):
            name = source.relative_to(self.origin).as_posix()
            self.collector.add(source, name)
            self.aliases[source] = name
        self.seal = self.collector.seal({"cold_product_selections": [self.selection],
            "data_fixture_only": True, "native_calls": 0, "real_compiler_admission_claimed": False})

    def write(self, path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw);path.chmod(0o600)
        self.records[path] = raw
        return raw

    def record(self, path):
        return {"path": str(path), **pin(self.records[path])}

    def mutate(self, path, raw):
        name = self.aliases[path]
        (self.collector.root / name).write_bytes(raw)
        container = json.loads((self.collector.root / "CAPTURE.json").read_bytes())
        container["files"][name].update(pin(raw))
        (self.collector.root / "CAPTURE.json").write_bytes(capsule.encode(container))

    def run(self, callback=None):
        self.observation = {}
        def action(view):
            products = reader.ColdProducts(view, self.selection)
            self.products = products
            return callback(products) if callback else products.admit_inner(self.manifest, self.image)
        return capsule.read_semantics(self.collector.root, self.seal["source"]["sha256"], action,
                                      observation=self.observation)


class ColdReadbackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.f = ColdFixture(self.temp.name)

    def rejected(self, path, raw, message):
        self.f.mutate(path, raw)
        with self.assertRaisesRegex(ValueError, message):self.f.run()
        self.assertEqual(self.f.observation["refusal_layer"], "semantic-reader")

    def test_complete_original_function_and_full_output(self):
        result = self.f.run()
        self.assertEqual(result["complete_cold_producer"]["full_output"]["bytes"], 1 << 20)
        node = next(n for n in ast.parse(self.f.paired).body if isinstance(n, ast.ClassDef) and n.name == "CompilerPair")
        method = next(n for n in node.body if isinstance(n, ast.FunctionDef) and n.name == "admit_cold_inner")
        actual = self.f.products.function_sources["paired"]["admit_cold_inner"]["ast_sha256"]
        self.assertEqual(actual, pin(ast.dump(method, include_attributes=False).encode())["sha256"])

    def test_full_output_tail_changed_with_rebound_container(self):
        p=self.f.product/'module.output.bin';b=bytearray(self.f.records[p]);b[-1]^=1
        self.rejected(p,bytes(b),'B3 child output')

    def test_published_image_prefix_changed(self):
        p=self.f.product/'module.output.bin';b=bytearray(self.f.records[p]);b[0]^=1
        self.rejected(p,bytes(b),'full B3 output')

    def test_short_output_is_not_an_original_full_buffer(self):
        p=self.f.product/'module.output.bin'
        self.rejected(p,self.f.records[p][:-1],'full B3 output')

    def test_request_capacity_not_relaxed(self):
        q=dict(self.f.request,capacity=(1<<20)-1)
        self.rejected(self.f.product/'module.request.json',encode(q),'B3 request')

    def test_request_origin_path_is_not_rewritten(self):
        q=dict(self.f.request,source='/different/original/module.input.bin')
        self.rejected(self.f.product/'module.request.json',encode(q),'B3 request')

    def test_complete_original_input_is_read(self):
        p=self.f.product/'module.input.bin';b=bytearray(self.f.records[p]);b[0]^=1
        self.rejected(p,bytes(b),'complete B3 input')

    def test_receipt_pin_is_not_a_pass_tag(self):
        p=self.f.product/'module.receipt.json';d=json.loads(self.f.records[p]);d['wall_elapsed_ns']=3
        self.rejected(p,encode(d),'producer record bytes changed')

    def test_actual_child_abi_is_checked(self):
        p=self.f.product/'module.stdout.log';d=json.loads(self.f.records[p]);d['abi_status']=1
        self.rejected(p,encode(d),'B3 child output')

    def test_actual_child_workspace_keys_are_checked(self):
        p=self.f.product/'module.stdout.log';d=json.loads(self.f.records[p]);del d['workspace_header']['248']
        self.rejected(p,encode(d),'workspace observation')

    def test_actual_runner_bytes_are_checked(self):
        p=self.f.hepta/'tools/hia_selfhost_child.py';b=bytearray(self.f.records[p]);b[-2]^=1
        self.rejected(p,bytes(b),'child runner differs')

    def test_actual_compiler_bytes_are_checked(self):
        p=self.f.origin/'cold/compiler.image.bin';b=bytearray(self.f.records[p]);b[0]^=1
        self.rejected(p,bytes(b),'pinned producer record differs')

    def test_route_is_not_relabelled_as_g3(self):
        self.rejected(self.f.product/'ROUTE.json',encode({'producer_path':'recursive-bool-g3'}),'B3 route')

    def test_foreign_original_read_is_refused_without_opening(self):
        with self.assertRaisesRegex(ValueError,'outside the sealed capsule'):
            self.f.run(lambda products: products.read('/etc/passwd'))

    def test_unsealed_selection_is_refused(self):
        self.f.selection=copy.deepcopy(self.f.selection);self.f.selection['runtime_source']['commit']='9'*40
        with self.assertRaisesRegex(ValueError,'not bound by the external source seal'):self.f.run()

    def test_closed_reader_refuses_before_any_read(self):
        self.f.run();self.f.products.paths.read=lambda path: self.fail('closed reader performed a read')
        with self.assertRaisesRegex(ValueError,'closed'):self.f.products.admit_inner(self.f.manifest,self.f.image)

    def test_cross_thread_refuses_before_any_read(self):
        def action(products):
            values=[]
            def worker():
                try:products.admit_inner(self.f.manifest,self.f.image)
                except BaseException as exc:values.append(exc)
            t=threading.Thread(target=worker);t.start();t.join()
            self.assertEqual(len(values),1);self.assertIsInstance(values[0],ValueError)
            self.assertIn('another thread',str(values[0]))
            return products.admit_inner(self.f.manifest,self.f.image)
        self.f.run(action)

    def test_original_eleven_probe_guard_reads_only_real_capsule_bytes(self):
        path = SOURCE / 'tests/hia_native/public_authority_ci/owner-reference/tests/hia_native/caller_owner_export/verify_readonly.py'
        raw = path.read_bytes()
        context = {'Path': Path, 'os': os, 'stat': stat, 'sys': sys, 'builtins': builtins,
            'ctypes': ctypes, 'mmap': mmap, 'subprocess': subprocess,
            'require': reader.require, 'sha': lambda value: pin(value)['sha256'],
            'read': lambda value: capsule.regular(value)[0]}
        proof = reader.functions(raw, ('snapshot', 'guarded'), context, str(path))
        actual = context['guarded'](self.f.run, roots=[self.f.collector.root],
            foreign_path=self.f.origin/'cold/compiler.image.bin')
        self.assertEqual(len(actual['probes']), 11)
        self.assertEqual(actual['before'], actual['after'])
        self.assertEqual(actual['native_or_rust_executions'], 0)
        self.assertTrue(actual['source_bound_guard'])
        self.assertEqual(set(proof), {'snapshot', 'guarded'})
        self.assertEqual(actual['evidence']['complete_cold_producer']['full_output']['bytes'], 1 << 20)


if __name__ == '__main__':
    unittest.main()
