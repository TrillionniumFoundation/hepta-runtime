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
