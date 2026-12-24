# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Versioned current service owner source selection; no compiler or target execution."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/public_hia_service_external.py"
spec = importlib.util.spec_from_file_location("current_service_owner_profile", SOURCE)
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
def load(name):
    return json.loads((ROOT / "native" / name).read_text())
class CurrentServiceOwner1420Tests(unittest.TestCase):
    def test_old_and_new_explicit_profiles_are_distinct(self):
        old = load("public_hia_service_current_sources.json")
        new = load("public_hia_service_current_1420_sources.json")
        self.assertEqual(owner.source_profile(old), owner.CURRENT_PROFILE)
        self.assertEqual(owner.source_profile(new), owner.CURRENT_PROFILE)
        self.assertEqual(owner.source_prefix(old), owner.CURRENT_UPSTREAM)
        self.assertEqual(owner.source_prefix(new), owner.CURRENT_1420_UPSTREAM)
        self.assertNotEqual(old["reviewed_source"], new["reviewed_source"])
    def test_original_legacy_default_preserved(self):
        old = load("public_hia_service_external_sources.json")
        self.assertIsNone(owner.source_profile(old))
        self.assertEqual(owner.source_prefix(old), owner.UPSTREAM)
    def test_versioned_source_wrong_pins_refuse(self):
        new = load("public_hia_service_current_1420_sources.json")
        for key,value in (("reviewed_source","0"*40),("reviewed_source_tree","0"*40),("current_author_contract",{"path":owner.CURRENT_CONTRACT,"bytes":1,"sha256":"0"*64}),("retained_prefix","authoring/unreviewed"),("profile","unreviewed")):
            with self.subTest(key=key):
                bad=copy.deepcopy(new)
                bad[key]=value
                with self.assertRaises(ValueError):
                    owner.source_profile(bad)
    def test_versioned_manifest_wrong_mode_or_member_refused(self):
        new=load("public_hia_service_current_1420_sources.json")
        self.assertEqual(len(new["files"]),224)
        before=owner.admit(ROOT,new)
        contract=owner.current_author_contract(new,before)
        self.assertEqual(len(contract["files"]),220)
        self.assertEqual(len(contract["author_closure"]["roles"]),64)
        bad=copy.deepcopy(new)
        bad["files"].pop("hepta/hia_diagnostics.py")
        with self.assertRaises(ValueError):
            owner.current_author_contract(bad,before)
        bad=copy.deepcopy(new)
        bad["files"]["hepta/hia_diagnostics.py"]["mode"]=0o600
        with self.assertRaises(ValueError):
            owner.admit(ROOT,bad)
