# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Release selection only: no SDK/config/host reads, no process invocation."""
import copy, json
from pathlib import Path
from unittest.mock import patch
import unittest
import release_dispatcher as d
import test_colab_integration as prior
import hepta_compute_base as r

class SelectionTests(unittest.TestCase):
    def argv(self,label="research-inputs",verb="submit"):
        prefix=["fixture","--provision-key","task-key"]
        if label is not None:prefix+=["--job-release",label]
        return prefix+["run",verb,"--key","fixed-key","--code-file","/fixture/code.py"]
    def plan(self,argv,runner=None,control=None):
        releases={"current":{"python":"/fixture/python","directory":"/fixture/current"},
                  "old":{"python":"/fixture/python","directory":"/fixture/old"},
                  "research-inputs":{"python":"/fixture/python","directory":"/fixture/new"}}
        with patch.object(d,"_account",return_value=Path("/fixture/state")), \
             patch.object(d,"_json_file",return_value={}), \
             patch.object(d,"_routing_map",return_value=(releases,"current",
                    {"old-sha":"old","new-sha":"research-inputs"},control)), \
             patch.object(d,"_ledger_runner",return_value=runner), \
             patch.object(d,"_verify_release") as verify:
            p=d.make_plan(argv,home="/fixture/home")
            self.assertEqual(verify.call_count,1)
            return p
    def test_01_registered_absent_key_selects_explicit(self):
        p=self.plan(self.argv())
        self.assertEqual(p.release,"research-inputs")
        self.assertEqual(p.reason,"explicit_allowlisted_absent_key")
    def test_02_absent_key_without_option_keeps_current(self):
        self.assertEqual(self.plan(self.argv(None)).release,"current")
    def test_03_original_runner_without_option_kept(self):
        self.assertEqual(self.plan(self.argv(None),runner="old-sha").release,"old")
    def test_04_existing_job_cannot_be_redirected(self):
        with self.assertRaises(d.DispatchError):self.plan(self.argv(),runner="old-sha")
    def test_05_existing_same_release_is_same_owner(self):
        self.assertEqual(self.plan(self.argv(),runner="new-sha").reason,"original_runner")
    def test_06_unregistered_release_refused(self):
        with self.assertRaises(d.DispatchError):self.plan(self.argv("not-registered"))
    def test_07_manage_selector_refused(self):
        with self.assertRaises(d.DispatchError):
            d._parse(["fixture","--job-release","research-inputs","manage","inventory"])
    def test_08_duplicate_selector_refused(self):
        with self.assertRaises(d.DispatchError):
            d._parse(["fixture","--job-release","a","--job-release","b","run","submit",
                      "--key","k","--code-file","/f"])
    def test_09_forwarded_account_argv_has_no_selector(self):
        p=self.plan(self.argv())
        self.assertNotIn("--job-release",p.command)
        self.assertNotIn("research-inputs",p.command)
        self.assertEqual(d._account_argv(self.argv()),tuple(self.argv(None)))
    def test_10_equal_form_stripped(self):
        a=["fixture","--job-release=research-inputs","run","submit",
           "--key","k","--code-file","/f"]
        self.assertEqual(self.plan(a).release,"research-inputs")
        self.assertFalse(any(x.startswith("--job-release") for x in self.plan(a).command))
    def test_11_manage_control_unchanged(self):
        c={"label":"control","python":"/fixture/python","directory":"/fixture/control"}
        p=self.plan(["fixture","manage","inventory"],control=c)
        self.assertEqual((p.release,p.reason),("control","current_manage_control"))

class PlanSelectionTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.IntegrationTests("test_01_colab_plan_envelope_binds_original")
        self.f.setUp()
    def tearDown(self):self.f.tearDown()
    def test_12_formal_router_freezes_selection_in_intent(self):
        x=self.f
        rec=x.route.plan("fixture-task",str(x.source),provider="colab",account="fixture",
            accelerator="cpu",private_input_manifest=str(x.manifest),
            colab_job_release="research-inputs")
        self.assertEqual(rec["intent"]["colab_job_release"],"research-inputs")
        self.assertEqual(rec["digest"],r.digest(r.canonical(rec["intent"])))
        a=x.route.colab_args(rec,"submit","--key","k")
        self.assertEqual(a[2:4],["--job-release","research-inputs"])
        self.assertNotIn("--job-release",x.route.colab_args(rec,"status","--job-id","j"))
    def test_13_selector_cannot_expand_provider_account_scope(self):
        x=self.f
        for provider,account,manifest in (("kaggle","fixture",str(x.manifest)),
                ("colab",None,str(x.manifest)),("colab","fixture",None)):
            with self.assertRaises(r.RouterError):
                x.route.plan("fixture-task",str(x.source),provider=provider,account=account,
                    private_input_manifest=manifest,colab_job_release="research-inputs")
        self.assertEqual(x.launcher.calls,[])
