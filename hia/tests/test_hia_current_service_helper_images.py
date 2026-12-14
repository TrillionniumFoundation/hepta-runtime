# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Image identity admission controls; these do not claim native qualification."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import public_current_service_helper as helper
import public_current_service_helper_images as images


def valid_results():
    return {
        "policy": {"cases": 328, "exact": True, "native_image_executed": True,
                   "semantic_fallback": False, "public_route_qualified": False},
        "observation": {"exact_original_observations": 490, "admission_controls": 36,
                        "passed": True, "native_image_executed": True,
                        "semantic_python_fallback": False, "original_sha256": helper.REFERENCE_PIN["sha256"],
                        "public_route_qualified": False},
        "actual": {"original_differentials": 12, "invalid_requests": 4,
                   "all_exact_values": True, "all_exact_canonical": True,
                   "actual_systemctl_executed": True, "dynamic_capture": True,
                   "application_capture_byte_cap": None, "native_image_executed": True,
                   "semantic_python_fallback": False, "public_route_qualified": False,
                   "pins": {"original": helper.REFERENCE_PIN["sha256"]},
                   "cancellation": {"original_child_gone": True, "native_return": 130},
                   "output_owner_closed": {"original_child_gone": True, "native_return": 130}},
    }


class CurrentImageIdentityControls(unittest.TestCase):
    def test_published_profile_binds_the_actual_qualification_author_and_complete_domain(self):
        profile = json.loads((ROOT / "native/current_service_helper_d5e29598.json").read_bytes())
        self.assertEqual(profile["image_admission_source"], helper.pin((ROOT / images.SELF).read_bytes()))
        self.assertEqual(profile["scope"], images.SCOPE)
        self.assertEqual(set(profile["construction_inputs"]), images.CONSTRUCTION_INPUTS)
        self.assertEqual(set(profile["current"]["images"]), images.SOURCE_NAMES)
        self.assertEqual(set(profile["original"]["images"]), images.SOURCE_NAMES)
        self.assertEqual(profile["original"]["helper"], helper.HELPER_PIN)
        self.assertEqual(profile["qualification"], images.qualifications(profile["qualification_results"]))
        self.assertEqual(profile["qualification_results"]["actual"]["pins"]["helper"],
                         profile["current"]["helper"]["sha256"])
        for name in images.SOURCE_NAMES:
            self.assertEqual(profile["original"]["images"][name]["source"], profile["current"]["images"][name]["source"])
            self.assertEqual(profile["current"]["images"][name]["source"], profile["construction_inputs"][name])

    def test_normal_builder_change_preserves_exact_previous_source_inverse(self):
        relation = json.loads((ROOT / "authoring/current_public_compiler/service_helper_image_composition.json").read_bytes())
        self.assertEqual(set(relation["files"]), {helper.SELF})
        row = relation["files"][helper.SELF]
        current = (ROOT / helper.SELF).read_text()
        self.assertEqual(helper.pin(current.encode()), row["current"])
        for changes in (row["changes"], list(reversed(row["changes"]))):
            original = current
            for change in changes:
                self.assertEqual(original.count(change["after"]), 1)
                original = original.replace(change["after"], change["before"])
            self.assertEqual(helper.pin(original.encode()), row["prior"])
            restored = original
            for change in row["changes"]:
                self.assertEqual(restored.count(change["before"]), 1)
                restored = restored.replace(change["before"], change["after"])
            self.assertEqual(restored, current)

    def test_unbound_image_profile_cannot_be_selected(self):
        owner = types.SimpleNamespace(_recheck=mock.Mock(), binding={"sources": {}})
        with mock.patch.object(images, "read") as read:
            with self.assertRaisesRegex(ValueError, "not source-bound"):
                images.load_profile(ROOT, owner, "native/current_service_helper_d5e29598.json")
            read.assert_not_called()

    def test_modified_bound_profile_cannot_be_selected(self):
        names = {images.SELF, "native/current_service_helper_d5e29598.json", *images.CONSTRUCTION_INPUTS}
        owner = types.SimpleNamespace(_recheck=mock.Mock(), binding={"sources": {name: {} for name in names}})
        with self.assertRaisesRegex(ValueError, "profile source differs"):
            images.load_profile(ROOT, owner, "native/current_service_helper_d5e29598.json")

    def test_identity_derivation_has_exact_full_inverse(self):
        original, _ = helper.derive(ROOT, helper.ACTOR)
        _, relation = images.current_actor(ROOT)
        current = original
        for row in relation["changes"]:
            self.assertEqual(current.count(row["before"]), 1)
            current = current.replace(row["before"], row["after"])
        self.assertEqual(helper.pin(current.encode()), relation["current"])
        inverse = current
        for row in reversed(relation["changes"]):
            self.assertEqual(inverse.count(row["after"]), 1)
            inverse = inverse.replace(row["after"], row["before"])
        self.assertEqual(inverse, original)
        self.assertFalse(relation["historical_image_identity_assertions_executed_for_current"])
        self.assertEqual(relation["historical_image_identity_assertions_replaced"], 1)

    def test_only_the_historical_image_identity_assertion_changes(self):
        original, _ = helper.derive(ROOT, helper.ACTOR)
        _, relation = images.current_actor(ROOT)
        current = original
        for row in relation["changes"]:
            current = current.replace(row["before"], row["after"])
        expected = helper.guard_nodes(original, ast.Assert)
        expected.remove(helper.guard_nodes(images.IDENTITY_BEFORE.strip(), ast.Assert)[0])
        self.assertEqual(expected, helper.guard_nodes(current, ast.Assert))
        self.assertEqual(helper.guard_nodes(original, ast.Raise), helper.guard_nodes(current, ast.Raise))
        def deadlines(source):
            return [ast.dump(k.value) for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call)
                    for k in n.keywords if k.arg == "timeout"]
        self.assertEqual(deadlines(original), deadlines(current))

    def test_modified_nonidentity_guard_is_rejected_before_execution(self):
        original, relation = helper.derive(ROOT, helper.ACTOR)
        # The original source relation must reject this before current derivation.
        with mock.patch.object(helper, "read", side_effect=lambda path:
            ((ROOT / path.relative_to(ROOT)).read_bytes().replace(b"assert restored == original[name]", b"assert True")
             if path == ROOT / helper.ACTOR else (ROOT / path.relative_to(ROOT)).read_bytes())):
            with self.assertRaisesRegex(ValueError, "complete original helper author differs"):
                images.current_actor(ROOT)

    def test_unregistered_compiler_cannot_admit_candidate_image(self):
        with self.assertRaisesRegex(ValueError, "actual current compiler required"):
            images.actual_member(types.SimpleNamespace(), ROOT / "native/ssh_request_admission.hepta", ROOT / "unknown")

    def test_complete_original_service_qualification_is_required(self):
        self.assertEqual(images.qualifications(valid_results())["original_stage_deadlines_seconds"], [600, 600])
        for family, field, invalid in (
            ("policy", "cases", 327), ("policy", "exact", False),
            ("observation", "exact_original_observations", 489),
            ("observation", "admission_controls", 35), ("observation", "passed", False),
            ("actual", "original_differentials", 11), ("actual", "invalid_requests", 3),
            ("actual", "actual_systemctl_executed", False), ("actual", "all_exact_canonical", False),
            ("actual", "application_capture_byte_cap", 8192), ("actual", "dynamic_capture", False),
        ):
            with self.subTest(family=family, field=field):
                rows = valid_results()
                rows[family][field] = invalid
                with self.assertRaises(ValueError):
                    images.qualifications(rows)

    def test_both_original_child_reap_obligations_are_required(self):
        for event in ("cancellation", "output_owner_closed"):
            for key, value in (("original_child_gone", False), ("native_return", 0)):
                with self.subTest(event=event, key=key):
                    rows = valid_results()
                    rows["actual"][event][key] = value
                    with self.assertRaisesRegex(ValueError, "original child lifecycle"):
                        images.qualifications(rows)

    def test_reference_and_fallback_cannot_change(self):
        for family in ("observation", "actual"):
            rows = valid_results()
            rows[family]["semantic_python_fallback"] = True
            with self.assertRaises(ValueError):
                images.qualifications(rows)
        rows = valid_results()
        rows["actual"]["pins"]["original"] = "0" * 64
        with self.assertRaises(ValueError):
            images.qualifications(rows)

    def test_service_evidence_cannot_claim_a_public_route(self):
        rows = valid_results()
        rows["actual"]["public_route_qualified"] = True
        with self.assertRaisesRegex(ValueError, "cannot claim the public route"):
            images.qualifications(rows)

    def test_current_pin_is_separate_from_unchanged_historical_pin(self):
        old = {"bytes": 10, "sha256": "a" * 64}
        current = {"bytes": 9, "sha256": "b" * 64}
        source = {"bytes": 7, "sha256": "c" * 64}
        name = "native/ssh_request_admission.hepta"
        profile = {"original": {"images": {name: {"source": source, "image": old}}},
                   "current": {"images": {name: {"source": source, "image": current}}}}
        compiler = object()
        row = {"path": name, "source": source, "image": current}
        with mock.patch.object(images, "actual_member", return_value=row):
            callback = images.admitted_callback(compiler, profile)
            callback(compiler, "ssh_request_admission", Path(name), Path("manifest"), {"qualified_image": old})
            with self.assertRaisesRegex(ValueError, "historical service helper image identity changed"):
                callback(compiler, "ssh_request_admission", Path(name), Path("manifest"), {"qualified_image": current})
            mutated = copy.deepcopy(profile)
            mutated["current"]["images"][name]["image"] = old
            with self.assertRaisesRegex(ValueError, "differs from its qualified profile"):
                images.admitted_callback(compiler, mutated)(compiler, "ssh_request_admission", Path(name), Path("manifest"), {"qualified_image": old})

    def test_provisional_or_external_profile_names_are_rejected(self):
        owner = types.SimpleNamespace(_recheck=mock.Mock())
        for name in ("candidate.json", "../native/profile.json", "/tmp/current_service_helper_x.json",
                     "native/public_hia_service_compiler.json"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "explicit named"):
                    images.load_profile(ROOT, owner, name)
        owner._recheck.assert_not_called()


if __name__ == "__main__":
    unittest.main()
