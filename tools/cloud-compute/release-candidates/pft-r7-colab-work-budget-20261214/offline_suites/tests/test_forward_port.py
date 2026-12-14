"""Actual deployed router classes, fake providers, and retained default identity."""
from pathlib import Path
import contextlib
import importlib.util
import io
import sys
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/"router"))
import hepta_compute_base as base
import hepta_compute_adoption as adoption
import test_hepta_compute as fixture
import test_resource_profiles as resource_tests
import test_work_file_budget as work_tests

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    spec.loader.exec_module(module)
    return module

old_base=load("original_router_base",ROOT/"baseline_router/hepta_compute_base.py")
saved=sys.modules["hepta_compute_base"]
try:
    sys.modules["hepta_compute_base"]=old_base
    old_adoption=load("original_router_adoption",ROOT/"baseline_router/hepta_compute_adoption.py")
finally:
    sys.modules["hepta_compute_base"]=saved

def as_adoption(f,cls=adoption.Router):
    coordinator=SimpleNamespace(layout=adoption.Layout(f.root))
    return cls(home=f.root,launcher=f.fake,_coordinator=coordinator)

class AdoptionResourceTests(resource_tests.RouterResourceTests):
    def setUp(self):
        super().setUp()
        self.f.router=as_adoption(self.f)

class AdoptionWorkFileTests(work_tests.WorkBudgetRouterTests):
    def setUp(self):
        super().setUp()
        self.f.router=as_adoption(self.f)

class LegacyAndEntrypointTests(unittest.TestCase):
    def fixture(self,cls,adopt=False):
        f=fixture.RouterTests(methodName="runTest");f.setUp()
        self.addCleanup(f.tearDown)
        f.router=as_adoption(f,cls) if adopt else cls(home=f.root,launcher=f.fake)
        return f

    def test_default_intent_bytes_and_digest_match_actual_previous_base_and_entry_class(self):
        for old,new,adopt in ((old_base.Router,base.Router,False),(old_adoption.Router,adoption.Router,True)):
            for provider in ("colab","kaggle"):
                with self.subTest(adoption=adopt,provider=provider):
                    before=self.fixture(old,adopt);after=self.fixture(new,adopt)
                    old_record=before.plan("same-default",provider=provider,account="account-a")
                    new_record=after.plan("same-default",provider=provider,account="account-a")
                    self.assertEqual(base.canonical(old_record["intent"]),base.canonical(new_record["intent"]))
                    self.assertEqual(old_record["digest"],new_record["digest"])
                    self.assertNotIn("colab_resource_profile",new_record["intent"])
                    self.assertEqual(sum(before.fake.effects.values())+sum(after.fake.effects.values()),0)

    def test_extended_kaggle_network_and_dataset_intents_still_match_previous_source(self):
        for old,new,adopt in ((old_base.Router,base.Router,False),(old_adoption.Router,adoption.Router,True)):
            with self.subTest(adoption=adopt):
                before=self.fixture(old,adopt);after=self.fixture(new,adopt)
                kwargs=dict(provider="kaggle",account="account-a",internet=True,dataset_sources=["owner/dataset"])
                a=before.plan("extended",**kwargs);b=after.plan("extended",**kwargs)
                self.assertEqual(a["intent"],b["intent"]);self.assertEqual(a["digest"],b["digest"])

    def test_default_wall_limit_and_colab_network_rejection_remain_in_actual_entry_class(self):
        for cls,adopt in ((base.Router,False),(adoption.Router,True)):
            f=self.fixture(cls,adopt)
            with self.assertRaisesRegex(base.RouterError,"COLAB_PROFILE_WALL_LIMIT_EXCEEDED"):
                f.plan("legacy-too-long",provider="colab",account="account-a",wall_seconds=601)
            with self.assertRaisesRegex(base.RouterError,"COLAB_EXPLICIT_NETWORK_OR_INPUT_REFS_UNSUPPORTED"):
                f.plan("network",provider="colab",account="account-a",internet=True)
            self.assertEqual(sum(f.fake.effects.values()),0)

    def test_actual_adoption_cli_has_closed_profile_without_changing_existing_flags(self):
        args=adoption.parser().parse_args(["plan","--request-id","id","--source","/fixture.py",
            "--provider","colab","--colab-resource-profile",base.COLAB_WORKFILE_RESOURCE,"--timeout","3600"])
        self.assertEqual(args.colab_resource_profile,base.COLAB_WORKFILE_RESOURCE)
        old=adoption.parser().parse_args(["plan","--request-id","id","--source","/fixture.py",
            "--provider","kaggle","--internet","--dataset-source","owner/dataset"])
        self.assertTrue(old.internet);self.assertEqual(old.dataset_source,["owner/dataset"])
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            adoption.parser().parse_args(["plan","--request-id","id","--source","/fixture.py",
                "--max-work-file-bytes","999999999"])

    def test_explicit_resource_profile_cannot_enter_kaggle_adoption(self):
        f=self.fixture(adoption.Router,True)
        with self.assertRaisesRegex(base.RouterError,"COLAB_RESOURCE_PROFILE_REQUIRES_EXPLICIT_PROVIDER"):
            f.plan("wrong-provider",provider="kaggle",account="account-a",
                   colab_resource_profile=base.COLAB_WORKFILE_RESOURCE)
        self.assertEqual(f.fake.calls,[])

if __name__=="__main__":
    unittest.main()
