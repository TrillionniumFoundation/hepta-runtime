# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Synthetic byte-reader controls only; no image maps or native entries."""
from __future__ import annotations
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "authoring/current_authority_g3/packing_semantics.py"
spec = importlib.util.spec_from_file_location("packing_semantics_controls", PATH)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
ORIGINAL = (ROOT / reader.READER).read_bytes()
TEST = (ROOT / reader.TEST).read_bytes()
COUNTS = (ROOT / reader.COUNTS).read_bytes()

def valid_mutations():
    body = next(n for n in ast.parse(TEST).body if isinstance(n, ast.ClassDef) and n.name == "PackerTests").body
    names = {"invoke", "test_native_valid_and_capacity_boundaries", "test_native_exact_profile_and_actual_image_pins"}
    return {"tests_run": 2, "counts": {"native_packer_calls": 30, "valid_native_packs": 1,
        "capacity_refusals": 2, "profile_refusals": 16, "image_pin_refusals": 11, "cached_build_checks": 0,
        "cached_build_refusals": 0, "arbitrary_checkout_processes": 0, "arbitrary_checkout_native_requests": 0},
        "controls": ([{"kind": "native-profile", "case": x, "code": 0xffffffff} for x in reader.PROFILE_CASES] +
                     [{"kind": "native-image", "case": x, "code": 0xffffffff} for x in reader.IMAGE_CASES]),
        "original_method_sources": {n.name: reader.pin(ast.get_source_segment(TEST.decode(), n).encode())
            for n in body if isinstance(n, ast.FunctionDef) and n.name in names},
        "all_selected_original_method_asts_exact": True, "original_cache_test_methods_executed": False}

class MutationObservationControls(unittest.TestCase):
    def test_original_support_subset_and_complete_packing_author_agree(self):
        support = {reader.ORIGINAL + "/" + name: {"source": name}
                   for name in ("README.md", "INPUTS.json", "qualify_images.py")}
        packing = {**support, reader.ORIGINAL + "/qualify_packing.py": {"source": "packer"},
                   reader.ORIGINAL + "/PACK_INPUTS.json": {"source": "inputs"}}
        a = {"commit": "a" * 40, "tree": "b" * 40, "files": support, "current_driver_sources": {}}
        b = {"commit": "a" * 40, "tree": "b" * 40, "files": packing}
        reader.matching_author_identity(a, b)

    def test_missing_packing_source_or_cross_tuple_is_refused(self):
        support = {reader.ORIGINAL + "/" + name: {"source": name}
                   for name in ("README.md", "INPUTS.json", "qualify_images.py")}
        a = {"commit": "a" * 40, "tree": "b" * 40, "files": support, "current_driver_sources": {}}
        b = {"commit": "a" * 40, "tree": "b" * 40, "files": copy.deepcopy(support)}
        with self.assertRaisesRegex(ValueError, "author domains"): reader.matching_author_identity(a, b)
        b["files"].update({reader.ORIGINAL + "/qualify_packing.py": {}, reader.ORIGINAL + "/PACK_INPUTS.json": {}})
        b["commit"] = "c" * 40
        with self.assertRaisesRegex(ValueError, "author domains"): reader.matching_author_identity(a, b)

    def test_observations_preserve_their_actual_scope(self):
        proof = reader.mutation_record(valid_mutations(), TEST, COUNTS)
        self.assertEqual((proof["native_calls"], proof["retained_refusal_observations"]), (30, 27))
        self.assertFalse(proof["per_call_full_buffer_records_retained"])
        self.assertFalse(proof["serialized_test_result_failure_fields_retained"])
        self.assertTrue(proof["initial_full_pack_buffers_are_a_separate_call"])

    def test_each_counter_and_its_integer_type_is_checked(self):
        for key in valid_mutations()["counts"]:
            row = valid_mutations(); row["counts"][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.mutation_record(row, TEST, COUNTS)

        row = valid_mutations(); row["counts"]["valid_native_packs"] = True
        with self.assertRaises(ValueError): reader.mutation_record(row, TEST, COUNTS)

    def test_complete_ordered_refusal_domain(self):
        changes = [lambda x: x.pop(), lambda x: x.reverse(), lambda x: x.append(copy.deepcopy(x[-1])),
                   lambda x: x[0].update(code=0), lambda x: x[0].update(case="other")]
        for change in changes:
            row = valid_mutations(); change(row["controls"])
            with self.subTest(change=change), self.assertRaises(ValueError):
                reader.mutation_record(row, TEST, COUNTS)

    def test_complete_original_method_bodies(self):
        row = valid_mutations(); row["original_method_sources"]["invoke"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError): reader.mutation_record(row, TEST, COUNTS)

    def test_unobserved_test_result_and_cache_claims_refused(self):
        for key, value in (("failures", 0), ("original_cache_test_methods_executed", True), ("tests_run", 4)):
            row = valid_mutations(); row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.mutation_record(row, TEST, COUNTS)


class SerializedQualifierControls(unittest.TestCase):
    """Real complete qualifier bodies, synthetic records, and no native entry."""
    def setUp(self):
        self.folder = Path("/synthetic-packing-source-readback")
        driver = reader.module((ROOT / reader.DRIVER).read_bytes(), ROOT / reader.DRIVER,
                               "_synthetic_serialized_qualifier")
        self.executed, relation = {}, {}
        for role, name in (("serial", "qualify_images.py"), ("packing", "qualify_packing.py")):
            raw, proof = driver.derive(role, (ROOT / reader.ORIGINAL / name).read_bytes())
            self.executed[self.folder / ("executed-" + name)] = raw
            relation[name] = proof
        self.in_memory_relation = relation
        self.runtime = {"commit": "a" * 40, "tree": "b" * 40}
        self.descriptor = {"synthetic_source_control_only": True}
        def source_pin(name):
            raw = (ROOT / name).read_bytes()
            return {**reader.pin(raw), "git_blob": hashlib.sha1(
                b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), "mode": "100644"}
        support_names = [reader.ORIGINAL + "/" + name for name in ("README.md", "INPUTS.json", "qualify_images.py")]
        packing_names = support_names + [reader.ORIGINAL + "/" + name for name in ("qualify_packing.py", "PACK_INPUTS.json")]
        current_names = [reader.DRIVER, reader.ORIGINAL + "/qualify_images.py", reader.ORIGINAL + "/qualify_packing.py"]
        author = {"commit": "c" * 40, "tree": "d" * 40,
                  "files": {name: source_pin(name) for name in support_names},
                  "current_driver_sources": {name: source_pin(name) for name in current_names}}
        self.packing_author = {"commit": author["commit"], "tree": author["tree"],
                               "files": {name: source_pin(name) for name in packing_names}}
        # This is the producer's actual serialization boundary: tuple edits
        # become JSON arrays. Every source byte and every other value stays exact.
        self.actual = json.loads(json.dumps({
            "schema": "hepta.runtime.current-authority-g3-driver.v1", "role": "packing", "status": "PASS",
            "original_qualification_status": "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS",
            "runtime_source": self.runtime, "compiler_custody": self.descriptor,
            "original_gates_reused": True, "production_activated": False, "new_default_profile_published": False,
            "qualification_author": author, "source_relations": relation,
            "actual_public_compiler_source": source_pin("scripts/public_current_member_compiler.py")}))

    def check(self):
        evidence = types.SimpleNamespace(folder=self.folder,
            owner=types.SimpleNamespace(runtime=ROOT, runtime_tuple=self.runtime),
            report={"status": "CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS",
                    "compiler_custody": self.descriptor, "qualification_author": self.packing_author},
            bound=lambda name: (ROOT / name).read_bytes(),
            read=lambda path: self.executed[path],
            document=lambda path: self.actual if path == self.folder / "CURRENT_G3_DRIVER.json" else None)
        return reader.qualifier_source(evidence)

    def test_complete_producer_json_round_trip_is_accepted(self):
        self.assertIsInstance(self.in_memory_relation["qualify_images.py"]["edits"][0], tuple)
        self.assertIsInstance(self.actual["source_relations"]["qualify_images.py"]["edits"][0], list)
        proof = self.check()
        self.assertEqual(proof["complete_executed_sources_rederived"], self.in_memory_relation)
        self.assertEqual(proof["native_calls_executed_by_reader"], 0)

    def test_complete_reader_diff_is_only_serialized_relation_comparison(self):
        current = PATH.read_bytes()
        previous = b'    require(actual["source_relations"] == relation, "actual full qualifier inverse relation differs")\n'
        replacement = (b'    require(json.dumps(actual["source_relations"], sort_keys=True, separators=(",", ":"), allow_nan=False)\n'
                       b'            == json.dumps(relation, sort_keys=True, separators=(",", ":"), allow_nan=False),\n'
                       b'            "actual full qualifier inverse relation differs")\n')
        self.assertEqual(current.count(replacement), 1)
        restored = current.replace(replacement, previous, 1)
        self.assertEqual(reader.pin(restored), {"bytes": 17376,
            "sha256": "f5b8780cf6a1b9d07746912b8c72e55a40e9f635152b781142d6a13c28cc9217"})

    def test_reordered_or_modified_full_edit_array_is_refused(self):
        original = copy.deepcopy(self.actual["source_relations"])
        for mutation in (lambda row: row["edits"].reverse(),
                         lambda row: row["edits"][0].__setitem__(1, row["edits"][0][1] + "\n"),
                         lambda row: row["edits"].pop()):
            self.actual["source_relations"] = copy.deepcopy(original)
            mutation(self.actual["source_relations"]["qualify_images.py"])
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "full qualifier inverse"):
                self.check()

    def test_json_boolean_cannot_be_replaced_by_equal_python_integer(self):
        self.actual["source_relations"]["qualify_images.py"]["whole_original_source_inverse_exact"] = 1
        with self.assertRaisesRegex(ValueError, "full qualifier inverse"):
            self.check()

    def test_serialized_proof_does_not_replace_executed_source_bytes(self):
        path = self.folder / "executed-qualify_packing.py"
        self.executed[path] += b"\n"
        with self.assertRaisesRegex(ValueError, "executed complete qualifier source"):
            self.check()


class KernelByteControls(unittest.TestCase):
    def setUp(self):
        self.folder = Path("/synthetic-kernel-reader-control")
        self.cases = reader.module((ROOT / reader.CASE / "cases.py").read_bytes(),
            ROOT / reader.CASE / "cases.py", "_synthetic_kernel_cases")
        c = self.cases
        self.bytes, self.documents = {}, {}
        self.outer = {"pid": 1000, "pgid": 1000, "parent_pid": 900}
        rows, originals, observations = [], [], []
        for context, mode in ((101, 2), (102, 1)):
            label = "kernel-http" if mode == 2 else "kernel-stdio"
            headers = c.GOOD if mode == 2 else []
            owner = hashlib.sha256(b"hepta-runtime/private-operator-credential/v1\0" + c.TOKEN).hexdigest() if mode == 2 else "1" * 64
            requests = [(0, headers), (3, headers), (3, headers), (1, headers), (3, []), (3, headers + [(b"origin", b"null")])]
            stdin = b"".join(c.wire(op, hs) + b"\n" for op, hs in requests)
            scope = b"HROWR001" + struct.pack("<Q", int(mode == 2)) + owner.encode()
            start = {"context": context, "operation": "start", "mode": mode,
                "token_file_hex": (c.TOKEN + b"\n").hex(), "file_mode": 0o600, "entropy_seed": 7,
                "entropy_fail": 0, "owner_failure": False, "missing_file": False, "code": 0, "output_hex": ""}
            if mode == 1: start.update(stdio_fallback_source="native-os-observation", observed_stdio_fallback=owner)
            originals.append(start); observations.append({"context": context, "code": 0, "output_hex": "", "binding": None})
            output, binding = [], None
            for ordinal, (op, hs) in enumerate(requests):
                code = c.UNAUTHORIZED if mode == 2 and ordinal == 4 else c.FORBIDDEN if mode == 2 and ordinal == 5 else 0
                body = b"" if code or op == 0 else bytes((int(mode == 2),)) if op == 1 else scope
                output.append((struct.pack("<I", code) + body).hex().encode() + b"\n")
                if not code and op != 0: binding = {"owner": owner, "authenticated": mode == 2}
                originals.append({"context": context, "operation": "request", "request_op": op,
                    "headers": [[n.hex(), v.hex()] for n, v in hs], "payload_hex": "", "code": code, "output_hex": body.hex()})
                observations.append({"context": context, "code": code, "output_hex": body.hex(), "binding": binding})
            originals.append({"context": context, "operation": "shutdown", "code": 0, "output_hex": ""})
            observations.append({"context": context, "code": 0, "output_hex": "", "binding": None})
            stdout = b"".join(output); stem = self.folder / "kernel"
            self.bytes[stem / (label + ".stdin")] = stdin
            self.bytes[stem / "processes" / (label + ".stdout")] = stdout
            self.bytes[stem / "processes" / (label + ".stderr")] = b""
            fixture = str(stem / "owned-fixture")
            command = [str(self.folder / "native-authority.elf")]
            command += ["--authority-http-token", fixture + "/kernel-http-token"] if mode == 2 else ["--authority-stdio"]
            process = {"schema": "hepta.runtime.owner-export-process.v1", "label": label, "started": True,
                "start_new_session": True, "timed_out": False, "returncode": 0, "timeout_seconds": 60,
                "elapsed_ns": 1_000_000, "pid": context + 1000, "pgid": context + 1000, "parent_pid": 1000,
                "command": command, "cwd": fixture, "stdin": label + ".stdin", "stdin_sha256": reader.pin(stdin)["sha256"]}
            for stream, data in (("stdout", stdout), ("stderr", b"")):
                process[stream] = {"path": "processes/" + label + "." + stream, **reader.pin(data)}
            self.documents[stem / "processes" / (label + ".json")] = process
            rows.append({"label": label, "mode": mode, "context": context, "pid": process["pid"], "requests": 6,
                "input_sha256": reader.pin(stdin)["sha256"], "output_sha256": reader.pin(stdout)["sha256"],
                "owner": owner, "authenticated": mode == 2})
        self.documents[self.folder / "kernel/summary.json"] = {
            "schema": "hepta.runtime.owner-export.kernel.v2", "status": "PASS", "pid": 1000, "ppid": 900,
            "pgid": 1000, "rows": rows, "requests": 12, "original_rows": 16, "executable_sha256": "b" * 64,
            "runtime_python_required": False, "current_http_listener_qualified": False, "public_route_qualified": False}
        for label, values in (("original-input", originals), ("expected-original", observations)):
            self.bytes[self.folder / "kernel" / (label + ".jsonl")] = b"".join(
                json.dumps(row, sort_keys=True).encode() + b"\n" for row in values)

    def check(self):
        namespace = {"read": lambda p: self.bytes[p], "document": lambda p: self.documents[p],
            "require": reader.require, "sha": lambda raw: reader.pin(raw)["sha256"], "Path": Path,
            "struct": struct, "json": json, "capture": self.folder, "build": {"executable_sha256": "b" * 64},
            "actual_manifest": self.folder / "candidate-graph.json", "BASE": "tests/hia_native/caller_owner_export",
            "LIMITS": {"kernel-http": 60, "kernel-stdio": 60},
            "tree_files": lambda folder: {p.name: {} for p in (*self.bytes, *self.documents) if p.parent == folder}}
        namespace.update({n: getattr(self.cases, n) for n in ("TOKEN", "GOOD", "FORBIDDEN", "UNAUTHORIZED", "wire")})
        reader.functions(ORIGINAL, ("lines", "process", "attributed"), namespace, "<synthetic-original-reader>")
        original_process = namespace["process"]
        namespace["process"] = lambda folder, label: self.outer if label == "kernel-replay" else original_process(folder, label)
        tree, proof = reader.kernel_program(ORIGINAL)
        exec(compile(tree, "<synthetic-kernel-reader-control>", "exec", dont_inherit=True), namespace)
        namespace["check_original_kernel"]()
        return proof

    def test_complete_streams_pass_every_original_guard(self):
        proof = self.check()
        self.assertTrue(proof["whole_original_kernel_region_inverse_exact"])
        self.assertTrue(proof["all_original_kernel_require_asts_exact"])
        self.assertFalse(proof["original_outer_subprocess_command_fabricated"])
        self.assertEqual(proof["original_require_count"], 15)

    def test_changed_original_reader_refused(self):
        with self.assertRaisesRegex(ValueError, "semantic reader changed"):
            reader.kernel_program(ORIGINAL + b"\n")

    def test_actual_child_parent_status_and_original_budget_checked(self):
        row = self.documents[self.folder / "kernel/processes/kernel-http.json"]
        for key, value in (("parent_pid", 1), ("timeout_seconds", 61), ("timed_out", True), ("returncode", 1)):
            old = row[key]; row[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.check()
            row[key] = old

    def test_rehashed_wrong_semantic_reply_refused(self):
        path = self.folder / "kernel/processes/kernel-http.stdout"
        altered = b"01" + self.bytes[path][2:]; self.bytes[path] = altered
        self.documents[self.folder / "kernel/processes/kernel-http.json"]["stdout"] = {
            "path": "processes/kernel-http.stdout", **reader.pin(altered)}
        self.documents[self.folder / "kernel/summary.json"]["rows"][0]["output_sha256"] = reader.pin(altered)["sha256"]
        with self.assertRaisesRegex(ValueError, "actual kernel response"): self.check()

    def test_same_hash_cannot_select_foreign_executable(self):
        self.documents[self.folder / "kernel/processes/kernel-http.json"]["command"][0] = "/other/native-authority.elf"
        with self.assertRaisesRegex(ValueError, "actually built graph"): self.check()

    def test_missing_complete_original_mapping_row_refused(self):
        path = self.folder / "kernel/expected-original.jsonl"
        self.bytes[path] = b"".join(self.bytes[path].splitlines(keepends=True)[:-1])
        with self.assertRaisesRegex(ValueError, "comparison omitted"): self.check()

    def test_extra_unclaimed_process_file_refused(self):
        self.bytes[self.folder / "kernel/processes/extra.stdout"] = b""
        with self.assertRaisesRegex(ValueError, "child process files"): self.check()


if __name__ == "__main__":
    unittest.main(verbosity=2)
