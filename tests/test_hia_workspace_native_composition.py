#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Refusal controls for the new observer; these are not native qualification."""
import copy
from hashlib import sha256
import importlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch


def load(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


composition = load("hia_workspace_native_composition")
loaded = load("hia_workspace_native_loaded")
owner = load("hia_workspace_native_campaign")


def linked_fixture(edited=False):
    original = composition.business_workspace(edited=edited)
    app = copy.deepcopy(original["modules"][0]["core"]["functions"][0])
    lib = copy.deepcopy(original["modules"][1]["core"]["functions"][0])
    app["blocks"][0]["ops"][0]["attrs"]["function"] = "f1"
    lib["name"] = "f1"
    return original, {"schema": "hepta.hia.program.v7", "module": "core_workspace",
                      "functions": [app, lib], "exports": ["transform"]}


def elf_fixture():
    """Synthetic parser-only ELF; it is never loaded or reported as HIA output."""
    raw = bytearray(0x240 + 4 * 64)
    raw[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 3, 62, 1, 0, 64, 0x240, 0, 64, 56, 1, 64, 4, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0, 0, len(raw), len(raw), 4096)
    raw[0x100:0x106] = b"\xb8\x07\0\0\0\xc3"
    strings = b"\0transform\0"
    raw[0x1c0:0x1c0 + len(strings)] = strings
    struct.pack_into("<IBBHQQ", raw, 0x180 + 24, 1, 0x12, 0, 1, 0x100, 6)
    struct.pack_into("<IIQQQQIIQQ", raw, 0x240 + 64, 0, 1, 6, 0x100, 0x100, 6, 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 0x240 + 128, 0, 11, 2, 0x180, 0x180, 48, 3, 1, 8, 24)
    struct.pack_into("<IIQQQQIIQQ", raw, 0x240 + 192, 0, 3, 2, 0x1c0, 0x1c0, len(strings), 0, 0, 1, 0)
    return bytes(raw)


class WorkspaceCompositionControls(unittest.TestCase):
    def test_business_edit_changes_only_dependency_and_retains_real_cross_module_call(self):
        original, edited = composition.business_workspace(), composition.business_workspace(edited=True)
        self.assertEqual(original["modules"][0], edited["modules"][0])
        self.assertNotEqual(original["modules"][1], edited["modules"][1])
        self.assertEqual(original["modules"][0]["core"]["functions"][0]["blocks"][0]["ops"][0]["op"], "call")
        self.assertEqual(len(composition.workload()["cases"]), 256)
        for changed in (False, True):
            original, linked = linked_fixture(changed)
            result = composition.validate_linked(composition.wire(linked), original)
            self.assertEqual((result["modules"], result["functions"], result["direct_calls"]), (2, 2, 1))

    def test_bridge_readback_refuses_erased_module_call_and_changed_arithmetic(self):
        original, expected = linked_fixture()
        for mutation in ("missing", "call", "arithmetic", "schema", "export"):
            linked = copy.deepcopy(expected)
            if mutation == "missing":
                linked["functions"].pop()
            elif mutation == "call":
                linked["functions"][0]["blocks"][0]["ops"][0]["attrs"]["function"] = "transform"
            elif mutation == "arithmetic":
                linked["functions"][1]["blocks"][0]["ops"][0]["attrs"]["value"] = 5
            elif mutation == "schema":
                linked["schema"] = "hepta.hia.program.v8"
            else:
                linked["exports"].append("f1")
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                composition.validate_linked(composition.wire(linked), original)

    def test_duplicate_JSON_and_host_product_imports_are_refused(self):
        with self.assertRaises(ValueError):
            composition.strict_json(b'{"schema":1,"schema":2}')
        namespace = ModuleType("tools")
        namespace.__path__ = []
        with patch.dict(sys.modules, {"tools": namespace}), composition.ForbidProductPython():
            for name in ("hepta", "hepta.hia_program_native", "tools.build_hia_core_workspace_json_cli"):
                with self.subTest(name=name), self.assertRaisesRegex(ImportError, "host product implementation forbidden"):
                    importlib.import_module(name)
        with patch.dict(sys.modules, {"hepta": ModuleType("hepta")}):
            with self.assertRaisesRegex(ValueError, "preloaded"):
                with composition.ForbidProductPython():
                    self.fail("preloaded product authority was accepted")

    def test_bridge_trace_requires_one_native_exec_and_no_payload_or_host_fallback(self):
        path = Path("/exact/depot/hia-workspace-json")
        valid = b'42 execve("/exact/depot/hia-workspace-json", ["hia-workspace-json"], 0x1) = 0\n42 +++ exited with 0 +++\n'
        self.assertEqual(composition.validate_bridge_trace(valid, path)["exec_calls"], 1)
        for suffix in (b'43 execve("/usr/bin/python3", [], 0x1) = 0\n',
                       b'42 openat(AT_FDCWD, "payload.py", O_RDONLY) = 3\n',
                       b'42 clone(child_stack=NULL, flags=0) = 43\n',
                       b'42 mprotect(0x1000, 4096, PROT_EXEC) = 0\n'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                composition.validate_bridge_trace(valid + suffix, path)

    def test_required_machine_proof_cannot_be_replaced_by_encoding_or_loaded_observation(self):
        self.assertEqual(tuple(composition.objective()["required_claims"]), composition.REQUIRED_CLAIMS)
        claim = {"claim": "lowering_refinement", "status": "unsupported",
                 "global_safety_proved": False, "execution_authority_granted": False}
        self.assertEqual(composition.proof_rows({"checks": [claim]}, "lowering_refinement"), claim)
        checks = {"encoding": True, "loaded_bytes": True, "all_256_u8_inputs": True}
        self.assertEqual(composition.closure_status(checks, [claim], adopted=False), "HOLD")
        self.assertEqual(composition.closure_status(checks, [claim], adopted=True), "HOLD")
        self.assertEqual(composition.closure_status(checks, [], adopted=False), "HOLD")
        self.assertEqual(composition.closure_status(checks, [], adopted=True), "PASS")
        for result in ({}, {"checks": [claim, claim]},
                       {"checks": [{**claim, "execution_authority_granted": True}]}):
            with self.assertRaises(ValueError):
                composition.proof_rows(result, "lowering_refinement")


class LoadedObservationControls(unittest.TestCase):
    def test_complete_independent_ELF_inventory_and_actual_byte_comparison(self):
        raw = elf_fixture()
        inventory = loaded.elf_inventory(raw, "transform")
        self.assertEqual(inventory["symbol"], {"value": 0x100, "bytes": 6})
        info = SimpleNamespace(st_dev=os.makedev(8, 1), st_ino=99)
        rows = loaded.mappings("70000000-70001000 r-xp 00000000 08:01 99 /private/test.so\n")
        observed = loaded.mapped_segments(raw, inventory, 0x70000000, rows, info,
                                         lambda start, size: raw[:size])
        self.assertEqual(observed[0]["actual"], {"bytes": len(raw), "sha256": sha256(raw).hexdigest()})
        with self.assertRaisesRegex(ValueError, "actual loaded executable bytes differ"):
            loaded.mapped_segments(raw, inventory, 0x70000000, rows, info,
                                   lambda start, size: raw[:0x100] + b"\x90" + raw[0x101:size])

    def test_inode_offset_and_permissions_must_match_actual_mapping(self):
        raw = elf_fixture()
        inventory = loaded.elf_inventory(raw, "transform")
        info = SimpleNamespace(st_dev=os.makedev(8, 1), st_ino=99)
        for text in ("70000000-70001000 r-xp 00000000 08:01 100 /private/test.so\n",
                     "70000000-70001000 r-xp 00001000 08:01 99 /private/test.so\n",
                     "70000000-70001000 rwxp 00000000 08:01 99 /private/test.so\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                loaded.mapped_segments(raw, inventory, 0x70000000, loaded.mappings(text), info,
                                       lambda start, size: raw[:size])

    def test_supplied_ELF_refuses_writable_text_truncation_and_wrong_ISA(self):
        raw = elf_fixture()
        writable, wrong_isa = bytearray(raw), bytearray(raw)
        struct.pack_into("<I", writable, 68, 7)
        struct.pack_into("<H", wrong_isa, 18, 183)
        for changed in (raw[:-1], bytes(writable), bytes(wrong_isa)):
            with self.subTest(pin=sha256(changed).hexdigest()), self.assertRaises(ValueError):
                loaded.elf_inventory(changed, "transform")



class CampaignAuthorityControls(unittest.TestCase):
    def test_source_admission_requires_same_package_recipe_and_preserves_member_bound(self):
        # These are actual D2 release-member rows; installed entrypoint names
        # such as hia-source-build / hia-mcp-service belong to another layer.
        roles = [
            "hia-worker-port\tmcp_stdio_packer.hepta",
            "hia-workspace-compile\tcore_workspace_pipeline_packer.hepta\thia-workspace-compile.hepta=core_workspace_json.hepta\tcore_admission.hepta=core_admission.hepta\tcore_json_frontend.hepta=core_json_frontend.hepta\tselfhost.hepta=selfhost.hepta",
            "hia-release-owner\trelease_owner_packer.hepta\thia-release-owner.hepta=release_owner.hepta\trelease_dag.hepta=release_dag.hepta\tsha256_stream.hepta=sha256_stream.hepta",
            "hia-source-capture\tsource_capture_packer.hepta\thia-source-capture.hepta=source_capture.hepta\tsha256_stream.hepta=sha256_stream.hepta",
            "hia-worker-install-owner\tworker_install_owner_packer.hepta\thia-worker-install-owner.hepta=worker_install_owner.hepta\tworker_install_dag.hepta=worker_install_dag.hepta\tsha256_stream.hepta=sha256_stream.hepta",
            "\t".join(owner.ROLE)]
        raw = ("members\t6\n" + "\n".join(roles) + "\n").encode()
        admitted = owner.recipe_admission(raw)
        self.assertEqual((admitted["members_excluding_header"], admitted["lines_including_header"]), (6, 7))
        self.assertFalse(admitted["qualification_executed"])
        self.assertNotIn(b"hia-source-build", raw)
        self.assertNotIn(b"hia-mcp-service", raw)
        cases = [raw.replace(b"members\t6", b"members\t5"),
                 raw.replace(b"members\t6", b"members\t257"),
                 raw.replace(b"core_workspace_json_packer.hepta", b"other_packer.hepta"),
                 ("members\t5\n" + "\n".join(roles[:-1]) + "\n").encode(),
                 ("members\t7\n" + "\n".join(roles + [roles[-1]]) + "\n").encode()]
        for name in owner.MEMBER_ROLES:
            missing = [row for row in roles if row.split("\t")[0] != name]
            cases.append(("members\t5\n" + "\n".join(missing) + "\n").encode())
        # Installed source/service entries cannot substitute for their actual
        # source-generation and worker member recipes.
        cases.extend((raw.replace(b"hia-source-capture", b"hia-source-build"),
                      raw.replace(b"hia-worker-port", b"hia-mcp-service")))
        for damaged in cases:
            with self.subTest(raw=damaged[:100]), self.assertRaises(ValueError):
                owner.recipe_admission(damaged)

    def complete_HOLD_fixture(self):
        # Synthetic authority-validator fixture only; no execution receipt.
        parent = {"sources": {"runtime": {"commit": "reviewed"}, "hepta": {"commit": "reviewed"}},
                  "installed_binding": {"roles": {"one": {"sha256": "reviewed"}}},
                  "distribution_inputs": [{"package_sha256": "reviewed"}]}
        raw, path = b"exact retained parent", Path("/retained/report.json")
        child = {"schema": "hepta.runtime.current-native-workspace-composition.v1", "status": "HOLD",
                 "path_controls_complete": True, "cleanup_errors": [], "sources": parent["sources"],
                 "parent": {"path": str(path), **owner.pin(raw)},
                 "installed_binding": parent["installed_binding"],
                 "distribution": parent["distribution_inputs"][0],
                 "production_activated": False, "whole_worker_qualified": False,
                 "whole_backend_selfhosted": False,
                 "host_boundary": {"all_host_responsibilities_replaced": False,
                                   "observer_JSON_and_file_custody_hosted": True,
                                   "independent_dynamic_loader_hosted": True},
                 "blockers": [{"claim": "lowering_refinement", "status": "unsupported"}],
                 "adopted_workspace": False, "independent_multi_function_machine_semantics_proved": False,
                 "workspace_adoption_not_authorized": True,
                 "checks": {name: True for name in owner.PATH_CHECKS},
                 "evaluation_refusal": {"error": {"code": "E_HIA_CLAIM_REQUIRED"}}}
        child["checks"]["missing_required_proof_refused_and_previous_generation_retained"] = True
        return parent, child, raw, path

    def test_complete_HOLD_preserves_unsupported_proof_and_original_authorities(self):
        parent, child, raw, path = self.complete_HOLD_fixture()
        self.assertEqual(owner.validate_composition(parent, child, raw, path), "HOLD")
        for field, value in (("status", "PASS"), ("adopted_workspace", True),
                             ("independent_multi_function_machine_semantics_proved", True),
                             ("blockers", []), ("cleanup_errors", ["unreconciled"]),
                             ("distribution", {"package_sha256": "another"}),
                             ("parent", {"path": str(path), **owner.pin(b"other parent")}),
                             ("error", {"message": "uncompleted path"})):
            changed = copy.deepcopy(child)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                owner.validate_composition(parent, changed, raw, path)
        child["host_boundary"]["all_host_responsibilities_replaced"] = True
        with self.assertRaises(ValueError):
            owner.validate_composition(parent, child, raw, path)

    def test_PASS_requires_actual_multi_function_proof_and_conditional_adoption(self):
        parent, child, raw, path = self.complete_HOLD_fixture()
        child.update(status="PASS", blockers=[], adopted_workspace=True,
                     independent_multi_function_machine_semantics_proved=True)
        child["checks"]["independent_machine_proof_and_conditional_workspace_adoption_rollback"] = True
        self.assertEqual(owner.validate_composition(parent, child, raw, path), "PASS")
        for missing in (owner.PATH_CHECKS[0],
                        "independent_machine_proof_and_conditional_workspace_adoption_rollback"):
            changed = copy.deepcopy(child)
            del changed["checks"][missing]
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                owner.validate_composition(parent, changed, raw, path)

if __name__ == "__main__":
    unittest.main()
