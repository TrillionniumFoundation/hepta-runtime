#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Protocol controls use owned temporary files and a fake service only.

No positive production receipt is emitted. Service subprocesses are disabled.
Native launchd qualification is a separate gate.
"""
import copy
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mac_runtime_upgrade", ROOT / "deploy/mac_runtime_upgrade.py")
U = importlib.util.module_from_spec(spec)
spec.loader.exec_module(U)

def write(path, raw, mode=0o600):
    path.write_bytes(raw)
    path.chmod(mode)
    return {"path": str(path), "sha256": U.sha(raw)}

def image(path):
    return U.P.snapshot(path, 1024)[1]

class Service:
    def __init__(self, label, plist, old, new):
        self.target = "gui/" + str(os.getuid()) + "/" + label
        self.plist, self.old, self.new = plist, old, new
        self.count, self.calls, self.state = 1, [], "running"
        self.loaded = old
        self.failure = None

    def process(self):
        return {"pid": 1000 + self.count, "euid": os.geteuid(), "ruid": os.getuid(),
            "start_identity": {"kind": "darwin_proc_bsdinfo", "seconds": self.count,
                               "microseconds": 4},
            "loaded_path": self.loaded["path"]}

    def observe(self):
        if self.state == "absent":
            return {"target": self.target, "state": "absent"}
        if self.state == "inactive":
            argv = plistlib.loads(self.plist.read_bytes())["ProgramArguments"]
            return {"target": self.target, "state": "registered_inactive",
                    "registration": {"path": str(self.plist), "program": argv[0],
                                     "launchd_state": "not running"}}
        return {"target": self.target, "state": "running", "process": self.process(),
                "loaded_image": {"path": self.loaded["path"], **U.stable(self.loaded)}}

    def original_gone(self, service):
        return self.state != "running" or self.process() != service["process"]

    def dispatch(self, action):
        self.calls.append(action)
        if self.failure == "before":
            self.failure = None
            raise RuntimeError("simulated uncertain dispatch before effect")
        if action.endswith("_stop"):
            self.state = "absent"
        else:
            self.state, self.count = "running", self.count + 1
            self.loaded = self.new if action.startswith("f_") else self.old
        if self.failure == "after":
            self.failure = None
            raise RuntimeError("simulated connection loss after effect")
        return {"returncode": 0, "retired": True, "stdout": "", "stderr": "", "error": None}

class Protocol(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="protocol-", dir=ROOT / "tests")
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        for name in ("old", "new"):
            (self.root / name).mkdir(mode=0o700)
            write(self.root / name / "hepta-runtime", (name + " inert fixture\n").encode(), 0o700)
        self.old, self.new = image(self.root/"old/hepta-runtime"), image(self.root/"new/hepta-runtime")
        self.pointer = self.root/"current"
        self.pointer.symlink_to(self.root/"old")
        self.config, self.plist = self.root/"runtime.json", self.root/"service.plist"
        self.before = {"state_dir": str(self.root/"state"), "hia_worker": {"fixture": "old"}}
        self.after = {"state_dir": str(self.root/"state"), "hia_worker": {"fixture": "new"}}
        write(self.config, U.encode(self.before))
        self.label = "org.trillionnium.hepta.upgrade.control"
        argv = [str(self.pointer/"hepta-runtime"), "mcp", "--runtime-config", str(self.config)]
        plist = {"Label": self.label, "ProgramArguments": argv, "RunAtLoad": True, "KeepAlive": False}
        write(self.plist, plistlib.dumps(plist))
        next_plist = {**plist, "ProgramArguments": [*argv, "--runtime-private-config-receipt"]}
        self.request = {"schema":"hepta.mac.runtime-upgrade.request.v1", "operation_id":"owned-fixture",
            "label":self.label, "live_paths":{"config":str(self.config),"pointer":str(self.pointer),"plist":str(self.plist)},
            "baseline_binary":{"path":self.old["path"],"sha256":self.old["sha256"]},
            "candidate_binary":{"path":self.new["path"],"sha256":self.new["sha256"]},
            "candidate_config":write(self.root/"candidate-config.json",U.encode(self.after)),
            "candidate_plist":write(self.root/"candidate.plist",plistlib.dumps(next_plist))}
        self.service = Service(self.label, self.plist, self.old, self.new)
        self.bundle = self.root/"operation"
        self.receipt = U.prepare(self.request, self.bundle, self.service,
            qualifier=lambda *args: {"retained_inputs":{}, "whole_contract_sha256":"c"*64,
                                    "baseline_whole_contract_sha256":"d"*64})
        self.expected = self.receipt["plan_sha256"]
        self.plan = U.load(self.bundle, self.expected)
        self.admitted = {"issued_unix": int(time.time())-1, "expires_unix": int(time.time())+800}
        self.admission = {"path":str(self.root/"unused-admission"),"sha256":"e"*64}
        self.admit_patch = patch.object(U.Q, "admit", return_value=(self.admitted, {"sha256":"e"*64}))
        self.admit_patch.start()
        self.process_patch = patch.object(U, "run_fixed", side_effect=AssertionError("native subprocess forbidden"))
        self.process_patch.start()

    def tearDown(self):
        self.process_patch.stop()
        self.admit_patch.stop()
        self.temp.cleanup()

    def step(self, direction="forward"):
        return U.step(self.bundle,self.expected,self.admission,direction,self.service)

    def forward(self):
        for _ in range(5):
            self.step()
        self.assertEqual(self.step()["status"],"completion_evidence_required")

    def test_prepare_has_no_service_or_live_file_effect(self):
        self.assertEqual(self.service.calls, [])
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.before)
        self.assertFalse(Path(self.plan["owner_path"]).exists())
        self.assertEqual(self.receipt["status"],"prepared_only")

    def test_forward_changes_all_three_resources_and_one_stop_one_start(self):
        self.forward()
        self.assertEqual(self.service.calls,["f_stop","f_start"])
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.after)
        self.assertEqual(self.pointer.resolve(),self.root/"new")
        self.assertIn("--runtime-private-config-receipt",plistlib.loads(self.plist.read_bytes())["ProgramArguments"])

    def test_explicit_rollback_restores_all_three_resources(self):
        self.forward()
        for _ in range(5):
            self.step("rollback")
        self.assertEqual(self.service.calls,["f_stop","f_start","r_stop","r_start"])
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.before)
        self.assertEqual(self.pointer.resolve(),self.root/"old")
        self.assertNotIn("--runtime-private-config-receipt",plistlib.loads(self.plist.read_bytes())["ProgramArguments"])
        with self.assertRaises(ValueError):
            self.step("forward")

    def test_partial_file_transition_can_rollback_while_stopped(self):
        self.step();self.step()
        for _ in range(5):
            self.step("rollback")
        self.assertEqual(self.service.calls,["f_stop","r_start"])
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.before)
        journal=U.Journal(self.bundle)
        self.assertTrue(journal.get("r_pointer.done")["skipped"])
        self.assertTrue(journal.get("r_plist.done")["skipped"])

    def test_rollback_before_original_stop_is_refused(self):
        with self.assertRaises(ValueError):
            self.step("rollback")
        self.assertEqual(self.service.calls,[])

    def test_unknown_stop_after_effect_is_observed_without_replay(self):
        self.service.failure="after"
        with self.assertRaises(RuntimeError):
            self.step()
        self.assertEqual(self.step()["status"],"observation_required")
        result=U.observe(self.bundle,self.expected,self.service)
        self.assertEqual(result["status"],"original_effect_observed")
        self.assertEqual(self.service.calls,["f_stop"])

    def test_unknown_stop_before_effect_remains_unknown(self):
        self.service.failure="before"
        with self.assertRaises(RuntimeError):
            self.step()
        count=len(U.Journal(self.bundle).rows)
        for _ in range(3):
            result=U.observe(self.bundle,self.expected,self.service)
            self.assertEqual(result["status"],"original_effect_unknown")
        self.assertEqual(len(U.Journal(self.bundle).rows),count)
        self.assertEqual(self.step("rollback")["status"],"observation_required")
        self.assertEqual(self.service.calls,["f_stop"])

    def test_lost_rename_receipt_uses_original_staged_inode(self):
        self.step()
        with patch.object(U,"observe_pending",side_effect=RuntimeError("connection lost")):
            with self.assertRaises(RuntimeError):
                self.step()
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.after)
        self.assertEqual(self.step()["status"],"observation_required")
        result=U.observe(self.bundle,self.expected,self.service)
        self.assertEqual(result["action"],"f_config")
        self.assertEqual(self.service.calls,["f_stop"])

    def test_same_bytes_foreign_inode_does_not_satisfy_unknown_rename(self):
        self.step()
        with patch.object(U,"observe_pending",side_effect=RuntimeError("connection lost")):
            with self.assertRaises(RuntimeError):self.step()
        foreign=self.root/"foreign-config"
        write(foreign,self.config.read_bytes())
        os.replace(foreign,self.config)
        self.assertEqual(U.observe(self.bundle,self.expected,self.service)["status"],"original_effect_unknown")

    def test_staged_inode_substitution_is_refused(self):
        self.step()
        stage=self.bundle/"stage-config-after"
        fresh=self.root/"replacement"
        write(fresh,stage.read_bytes())
        os.replace(fresh,stage)
        with self.assertRaises(ValueError):
            self.step()
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.before)

    def test_drifted_live_config_refused_before_stop(self):
        write(self.config,U.encode({"drift":True}))
        with self.assertRaises(ValueError):self.step()
        self.assertEqual(self.service.calls,[])

    def test_drifted_candidate_binary_refused_before_stop(self):
        write(Path(self.new["path"]),b"changed",0o700)
        with self.assertRaises(ValueError):self.step()
        self.assertEqual(self.service.calls,[])

    def test_drifted_baseline_binary_refused_before_stop(self):
        write(Path(self.old["path"]),b"changed",0o700)
        with self.assertRaises(ValueError):self.step()
        self.assertEqual(self.service.calls,[])

    def test_competing_owner_cannot_be_displaced(self):
        write(Path(self.plan["owner_path"]),U.encode({"foreign":True}))
        with self.assertRaises(ValueError):self.step()
        self.assertEqual(self.service.calls,[])

    def test_nonblocking_lease_contention_refused(self):
        with U.Lease(self.plan["lease_path"]):
            with self.assertRaises(OSError):
                self.step()
        self.assertEqual(self.service.calls,[])

    def test_missing_owner_after_claim_is_not_recreated(self):
        self.step()
        Path(self.plan["owner_path"]).unlink()
        with self.assertRaises(FileNotFoundError):self.step()
        self.assertEqual(self.service.calls,["f_stop"])

    def test_expiry_at_dispatch_boundary_retains_intent_without_effect(self):
        original=U.Q.window
        calls=[]
        def expires(document,now):
            calls.append(1)
            if len(calls)==2:raise ValueError("expired after durable intent")
            return original(document,now)
        with patch.object(U.Q,"window",side_effect=expires):
            with self.assertRaises(ValueError):self.step()
        self.assertEqual(self.service.calls,[])
        self.assertEqual(self.step()["status"],"observation_required")

    def test_unknown_start_is_not_replayed(self):
        for _ in range(4):self.step()
        self.service.failure="after"
        with self.assertRaises(RuntimeError):self.step()
        self.assertEqual(self.step()["status"],"observation_required")
        self.assertEqual(U.observe(self.bundle,self.expected,self.service)["action"],"f_start")
        self.assertEqual(self.service.calls,["f_stop","f_start"])

    def test_rollback_uses_candidate_predecessor(self):
        self.forward()
        self.service.failure="before"
        with self.assertRaises(RuntimeError):self.step("rollback")
        self.assertEqual(U.observe(self.bundle,self.expected,self.service)["status"],"original_effect_unknown")
        self.assertEqual(self.service.calls,["f_stop","f_start","r_stop"])

    def test_original_started_service_cannot_change_before_next_effect(self):
        self.forward()
        self.service.count+=1
        with self.assertRaises(ValueError):self.step("rollback")
        self.assertEqual(self.service.calls,["f_stop","f_start"])

    def test_journal_hash_corruption_is_refused(self):
        self.step()
        path=self.bundle/"event-00.json"
        row=json.loads(path.read_bytes());row["previous"]="f"*64
        write(path,U.encode(row))
        with self.assertRaises(ValueError):U.Journal(self.bundle)

    def test_partial_journal_record_is_retained_and_refused(self):
        self.step()
        next_index=len(U.Journal(self.bundle).rows)
        path=self.bundle/f"event-{next_index:02d}.json"
        write(path,b'{"partial":')
        with self.assertRaises(ValueError):U.Journal(self.bundle)
        self.assertEqual(path.read_bytes(),b'{"partial":')

    def test_helper_drift_invalidates_plan(self):
        with patch.object(U,"identity",return_value={"different":"a"*64}):
            with self.assertRaises(ValueError):self.step()

    def test_plan_hash_drift_refused(self):
        with self.assertRaises(ValueError):
            U.load(self.bundle,"f"*64)

    def test_finish_requires_independent_completion(self):
        self.forward()
        with self.assertRaises(FileNotFoundError):
            U.finish(self.bundle,self.expected,{"path":str(self.root/"missing"),"sha256":"f"*64},self.service)
        self.assertTrue(Path(self.plan["owner_path"]).exists())

    def test_finish_releases_only_original_owner(self):
        self.forward()
        with patch.object(U.Q,"complete",return_value={"sha256":"f"*64}):
            result=U.finish(self.bundle,self.expected,{},self.service)
        self.assertEqual(result["status"],"completed")
        self.assertFalse(Path(self.plan["owner_path"]).exists())
        self.assertEqual(U.observe(self.bundle,self.expected,self.service)["status"],"completed")

    def test_lost_release_receipt_is_observed_without_service_action(self):
        self.forward()
        original=U.Journal.add
        def lose(journal,name,data):
            if name=="release.done":raise RuntimeError("lost publication")
            return original(journal,name,data)
        with patch.object(U.Q,"complete",return_value={"sha256":"f"*64}),patch.object(U.Journal,"add",lose):
            with self.assertRaises(RuntimeError):U.finish(self.bundle,self.expected,{},self.service)
        self.assertEqual(U.observe(self.bundle,self.expected,self.service)["status"],"completed")
        self.assertEqual(self.service.calls,["f_stop","f_start"])

    def test_alias_path_refused(self):
        alias=self.root/"alias"
        alias.symlink_to(self.root/"old",target_is_directory=True)
        with self.assertRaises(OSError):U.guard(alias/"hepta-runtime")

    def test_regular_hard_link_refused(self):
        link=self.root/"hardlink"
        os.link(self.config,link)
        with self.assertRaises(ValueError):U.guard(self.config)

    def test_unknown_plist_change_refused(self):
        next_path=Path(self.request["candidate_plist"]["path"])
        changed=plistlib.loads(next_path.read_bytes());changed["KeepAlive"]=True
        with self.assertRaises(ValueError):
            U.plist_delta(self.plist.read_bytes(),plistlib.dumps(changed),
                          self.label,str(self.pointer),str(self.config))


    def test_candidate_confirmed_absent_can_rollback_without_second_stop(self):
        self.forward()
        self.service.state="absent"
        for _ in range(5):self.step("rollback")
        self.assertEqual(self.service.calls,["f_stop","f_start","r_start"])
        self.assertTrue(U.Journal(self.bundle).get("r_stop.done")["skipped"])

    def test_registered_inactive_candidate_is_booted_out_once(self):
        self.forward()
        self.service.state="inactive"
        for _ in range(5):self.step("rollback")
        self.assertEqual(self.service.calls,["f_stop","f_start","r_stop","r_start"])
        self.assertEqual(U.P.decode(self.config.read_bytes()),self.before)

    def test_candidate_absence_without_retirement_cannot_rollback(self):
        self.forward();self.service.state="absent"
        with patch.object(self.service,"original_gone",return_value=False):
            with self.assertRaises(ValueError):self.step("rollback")
        self.assertEqual(self.service.calls,["f_stop","f_start"])

    def test_same_bytes_owner_replacement_refuses_next_effect(self):
        self.step()
        owner=Path(self.plan["owner_path"]);replacement=self.root/"foreign-owner"
        write(replacement,owner.read_bytes());os.replace(replacement,owner)
        with self.assertRaises(ValueError):self.step()
        self.assertEqual(self.service.calls,["f_stop"])

    def test_same_bytes_owner_replacement_refuses_observation(self):
        self.service.failure="after"
        with self.assertRaises(RuntimeError):self.step()
        owner=Path(self.plan["owner_path"]);replacement=self.root/"foreign-owner"
        write(replacement,owner.read_bytes());os.replace(replacement,owner)
        with self.assertRaises(ValueError):U.observe(self.bundle,self.expected,self.service)

    def test_finish_cannot_unlink_same_bytes_replacement_owner(self):
        self.forward()
        owner=Path(self.plan["owner_path"]);replacement=self.root/"foreign-owner"
        write(replacement,owner.read_bytes());os.replace(replacement,owner)
        with patch.object(U.Q,"complete",return_value={"sha256":"f"*64}):
            with self.assertRaises(ValueError):U.finish(self.bundle,self.expected,{},self.service)
        self.assertTrue(owner.exists())

class Policy(unittest.TestCase):
    def profile(self):
        original={"state_dir":"/owned/state","hosts":{
            "x230":{"execution_mode":"operator","allow_execute":True,
                    "allowed_read_path_prefixes":["/owned"],"allowed_write_path_prefixes":["/owned"]},
            "rog":{"execution_mode":"operator","allow_execute":True,
                   "allowed_read_path_prefixes":["/rog"],"allowed_write_path_prefixes":["/rog"]}},
            "hia_worker":{
            "host":"x230","state_root":"/owned/worker-state","artifact_roots":["/owned/input"],
            "timeout_seconds":120,"memory_max_bytes":1073741824,
            "working_directory":"/owned/old","python_executable":"/owned/python",
            "worker_sha256":"a"*64,"backend_sha256":"b"*64,"catalog_sha256":"c"*64}}
        new=copy.deepcopy(original)
        new["hia_worker"].update({
            "working_directory":"/owned/current","python_executable":"/owned/current-python",
            "worker_sha256":"d"*64,"backend_sha256":"e"*64,"catalog_sha256":"f"*64,
            "complete_pipeline_source_profile":U.Q.PROFILE,
            "complete_pipeline_source_root":"/owned/current",
            "complete_pipeline_source_manifest":"/owned/manifest.json",
            "complete_pipeline_source_manifest_sha256":"1"*64,
            "complete_pipeline_source_cold_report":"/owned/cold.json",
            "complete_pipeline_source_cold_report_sha256":"2"*64})
        return original,new

    def discovery(self):
        raw=b'{"test":"original"}'
        artifact={"id":"original","uri":"hia://artifacts/original","sha256":U.sha(raw)}
        pins={"worker_sha256":"a"*64,"backend_sha256":"b"*64,"catalog_sha256":"c"*64}
        arguments={"catalog_sha256":"c"*64,"artifact":artifact,"max_bytes":65536}
        response={"status":"completed","result":{"artifact":artifact,"encoding":"utf8",
                  "content":raw.decode(),"next_cursor":None}}
        row={"artifact":artifact,"names":["resources/original","profile_manifests/original"],"bytes":len(raw),
             "page_count":1,"pages":[{"arguments":arguments,"response":response}]}
        manifest={"schema":"hepta.hia.agent.manifest.v1","catalog_sha256":"c"*64,
                  "installation":pins,"profiles":{"original":{"id":"profile-original","sha256":artifact["sha256"]}},
                  "profile_manifests":{"original":artifact},"resources":{"original":artifact}}
        return {"schema":"hepta.hia.discovery-resource-observation.v1","status":"completed",
            "catalog_sha256":"c"*64,"installation":pins,"resource_count":1,
            "reference_count":2,"total_bytes":len(raw),"total_pages":1,"resources":[row]},pins,manifest

    def test_full_complete_pipeline_profile_supported(self):
        old,new=self.profile()
        U.Q.profile_delta(U.encode(old),U.encode(new))

    def test_unknown_policy_or_budget_changes_refused(self):
        old,new=self.profile()
        for key,value in (("timeout_seconds",121),("memory_max_bytes",1073741825),
                          ("host","another"),("state_root","/foreign")):
            with self.subTest(field=key):
                changed=copy.deepcopy(new);changed["hia_worker"][key]=value
                with self.assertRaises(ValueError):U.Q.profile_delta(U.encode(old),U.encode(changed))

    def test_missing_pipeline_field_refused(self):
        old,new=self.profile();new["hia_worker"].pop(U.Q.PIPELINE[-1])
        with self.assertRaises(ValueError):U.Q.profile_delta(U.encode(old),U.encode(new))

    def test_non_hia_policy_change_refused(self):
        old,new=self.profile();new["state_dir"]="/another"
        with self.assertRaises(ValueError):U.Q.profile_delta(U.encode(old),U.encode(new))

    def test_discovery_original_pages_verified(self):
        document,pins,manifest=self.discovery()
        U.Q.discovery(document,pins,manifest)

    def test_discovery_payload_drift_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["pages"][0]["response"]["result"]["content"]="different"
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_discovery_incomplete_terminal_cursor_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["pages"][0]["response"]["result"]["next_cursor"]="opaque"
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_discovery_unknown_original_owner_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["pages"][0]["response"]["status"]="unknown"
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_discovery_boolean_count_refused(self):
        document,pins,manifest=self.discovery();document["total_pages"]=True
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_discovery_replayed_or_rebound_arguments_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["pages"][0]["arguments"]["cursor"]="invented"
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_original_owner_tool_names_are_preserved(self):
        self.assertEqual(U.Q.OWNER_TOOLS,{"host_list","effective_config","process_start",
            "process_status","process_read","process_wait","process_cancel"})

    def test_old_activation_helper_is_not_imported(self):
        self.assertNotIn("mac_hia_activation",U.PINS)
        self.assertEqual(U.Q.PROFILE,"hepta.hia.agent.complete-pipeline-source-object.v1")


    def test_duplicate_names_within_one_resource_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["names"].append("resources/original")
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_self_consistent_incomplete_manifest_set_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["names"].remove("profile_manifests/original")
        document["reference_count"]=1
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_unissued_manifest_alias_refused(self):
        document,pins,manifest=self.discovery()
        document["resources"][0]["names"][0]="resources/invented"
        with self.assertRaises(ValueError):U.Q.discovery(document,pins,manifest)

    def test_incomplete_original_stdio_manifest_refused(self):
        document,pins,manifest=self.discovery()
        with self.assertRaises(ValueError):
            U.Q.original_manifest_and_pages([{"request":{},"response":{}}],document,pins)


    def test_existing_authorized_host_migration_uses_distinct_namespace(self):
        old,new=self.profile()
        profile=new["hia_worker"]
        profile.update({"host":"rog","state_root":"/rog/new-state","artifact_roots":["/rog/new-inputs"],
                        "working_directory":"/rog/source","python_executable":"/rog/python",
                        "complete_pipeline_source_root":"/rog/source",
                        "complete_pipeline_source_manifest":"/rog/manifest.json",
                        "complete_pipeline_source_cold_report":"/rog/cold.json"})
        U.Q.profile_delta(U.encode(old),U.encode(new))
        self.assertEqual(old["hia_worker"]["state_root"],"/owned/worker-state")

    def test_same_host_migration_cannot_alias_original_namespace(self):
        old,new=self.profile()
        new["hia_worker"]["state_root"]="/owned/worker-state/nested"
        with self.assertRaises(ValueError):U.Q.profile_delta(U.encode(old),U.encode(new))

    def test_migration_cannot_expand_host_policy(self):
        old,new=self.profile()
        new["hosts"]["x230"]["allowed_write_path_prefixes"]=["/"]
        with self.assertRaises(ValueError):U.Q.profile_delta(U.encode(old),U.encode(new))

    def test_prospective_target_cannot_invent_historical_loaded_identity(self):
        evidence={"schema":"hepta.mac.runtime-upgrade.rollback-target-evidence.v1",
            "status":"observed","basis":"original_release_and_new_private_stdio_probe",
            "historical_loaded_configuration_sha256":"f"*64,
            "historical_loaded_configuration_attested":True}
        with patch.object(U.Q,"value",return_value=(evidence,{"sha256":"a"*64})):
            with self.assertRaises(ValueError):U.Q.prospective_rollback_target({}, {})

    def test_partial_legacy_resource_reads_cannot_be_promoted_to_qualified(self):
        evidence={"schema":"hepta.mac.runtime-upgrade.rollback-target-evidence.v1",
            "status":"observed","basis":"original_release_and_new_private_stdio_probe",
            "historical_loaded_configuration_sha256":None,
            "historical_loaded_configuration_attested":False,
            "scope":["frozen_disk_configuration","baseline_binary","whole_native_tools","current_hia_manifest"],
            "legacy_discovery_resources_qualified":True}
        with patch.object(U.Q,"value",return_value=(evidence,{"sha256":"a"*64})):
            with self.assertRaises(ValueError):U.Q.prospective_rollback_target({}, {})


class ProspectiveEvidence(unittest.TestCase):
    """Inert evidence fixtures only; no OS service or production receipt."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="prospective-",dir=ROOT/"tests")
        self.root=Path(self.temp.name);self.root.chmod(0o700)
    def tearDown(self):
        self.temp.cleanup()
    def fixture(self, change=None):
        refs={}
        def put(name,value,raw=False,mode=0o600):
            data=value if raw else U.encode(value)
            refs[name]=write(self.root/(name+".json" if not raw else name+".bin"),data,mode)
            return U.P.snapshot(refs[name]["path"],16*1024*1024)[1]
        binary=put("baseline_image",b"inert fixture; never executed",True,0o700)
        pins={"worker_sha256":"a"*64,"backend_sha256":"b"*64,"catalog_sha256":"c"*64}
        baseline={"state_dir":str(self.root/"old-state"),
                  "hia_worker":{"host":"fixture","state_root":"/old/worker",**pins}}
        before=put("baseline_configuration",baseline)
        probe=copy.deepcopy(baseline);probe["state_dir"]=str(self.root/"private-state")
        probe["hia_worker"]["state_root"]="/new/private-worker"
        probe_meta=put("probe_configuration",probe,mode=0o400)
        release={"schema":"hepta-runtime.local-successor-release.v1","base_commit":"d"*40,
                 "runtime_config_sha256":before["sha256"],"launch_plist_sha256":"e"*64,
                 "artifacts":{"hepta-runtime":binary["sha256"]}}
        put("release_manifest",release)
        producer=put("probe_runner",b"owned inert source fixture\n",True)
        transport=put("transport_source",b"owned inert transport fixture\n",True)
        names=sorted((U.Q.HIA_TOOLS-{"hia_slot_status"})|U.Q.OWNER_TOOLS)
        tools=[{"name":name,"description":"Inert protocol control fixture",
            "inputSchema":{"type":"object"},"annotations":{"readOnlyHint":True,
                "destructiveHint":False,"idempotentHint":True,"openWorldHint":False}} for name in names]
        native={"tools":tools};contract=U.C.make_contract(tools)
        put("native_tools",native);put("whole_contract",contract)
        manifest={"schema":"hepta.hia.agent.manifest.v1","catalog_sha256":pins["catalog_sha256"],
                  "installation":pins}
        manifest_raw=U.encode(manifest);manifest_ref={"id":"fixture","sha256":U.sha(manifest_raw),
                                                     "uri":"hia://artifacts/fixture"}
        put("manifest",manifest)
        process={"pid":1001,"euid":probe_meta["uid"],"ruid":probe_meta["uid"],
             "loaded_path":binary["path"],"start_identity":{"kind":"darwin_proc_bsdinfo",
                 "seconds":1234,"microseconds":5678}}
        descriptor=("p1001\0\nftxt\0D"+hex(binary["device"])+"\0i"+str(binary["inode"])+
                    "\0n"+binary["path"]+"\0\n").encode()
        process_record={"process":copy.deepcopy(process),"loaded_image":binary,
                        "input_guard":probe_meta,"lsof_original_hex":descriptor.hex()}
        domain_describe={"contract_version":1,"status":"completed","result":{"manifest":manifest_ref}}
        arguments={"catalog_sha256":pins["catalog_sha256"],"artifact":manifest_ref,"max_bytes":65536}
        domain_read={"contract_version":1,"status":"completed","result":{"artifact":manifest_ref,
            "encoding":"utf8","content":manifest_raw.decode(),"next_cursor":None}}
        def row(identity,method,params,result):
            return {"request":{"jsonrpc":"2.0","id":identity,"method":method,"params":params},
                    "response":{"jsonrpc":"2.0","id":identity,"result":result}}
        transcript=[row(1,"tools/list",{},{"tools":tools[:9],"nextCursor":"opaque"}),
            row(2,"tools/list",{"cursor":"opaque"},{"tools":tools[9:]}),
            row(3,"tools/call",{"name":"hia_describe","arguments":{"section":"manifest"}},
                {"structuredContent":domain_describe}),
            row(4,"tools/call",{"name":"hia_read","arguments":arguments},
                {"structuredContent":domain_read})]
        report={"schema":"hepta.mac.rollback-target-probe.v2","status":"PASSED",
            "scope":["frozen_disk_configuration","baseline_binary","whole_native_tools","current_hia_manifest"],
            "original_configuration":before,"probe_configuration":probe_meta,"probe_input_guard":probe_meta,
            "binary":binary,"release_manifest":refs["release_manifest"],
            "original_private_runtime_exit":0,"original_private_process_group_retired":True,
            "guarded_inputs_unchanged":True,"production_state_opened":False,"service_changed":False,
            "actual_configured_stdio_mcp":True,"historical_loaded_configuration_sha256":None,
            "historical_loaded_configuration_attested":False,"legacy_discovery_resources_qualified":False,
            "unknown_request_replay_authorized":False,"private_process_pid":process["pid"],
            "private_process":copy.deepcopy(process),"producer_source":producer,"transport_source":transport,
            "tool_count":len(tools),"whole_contract_sha256":contract["catalog_sha256"],"captures":{}}
        fixture={"report":report,"process":process_record,"process_end":copy.deepcopy(process),"transcript":transcript}
        if change:change(fixture)
        put("private_process",fixture["process"]);put("private_process_end",fixture["process_end"])
        put("stdio_transcript",fixture["transcript"])
        for key,name in [("private_process","private-process-start.json"),("private_process_end","private-process-end.json"),
                         ("native_tools","native-tools.json"),("whole_contract","whole-contract.json"),
                         ("manifest","manifest.original.json"),("stdio_transcript","stdio-transcript.json")]:
            report["captures"][name]=refs[key]
        put("probe_report",report)
        del refs["baseline_image"]
        evidence={"schema":"hepta.mac.runtime-upgrade.rollback-target-evidence.v1","status":"observed",
            "basis":"original_release_and_new_private_stdio_probe","historical_loaded_configuration_sha256":None,
            "historical_loaded_configuration_attested":False,"legacy_discovery_resources_qualified":False,
            "scope":report["scope"],"originals":refs}
        evidence_ref=write(self.root/"evidence.json",U.encode(evidence))
        plan={"resources":{"config":{"before":{"sha256":before["sha256"]}},
              "plist":{"before":{"sha256":"e"*64}}},"images":{"before":binary},
              "qualification":{"baseline_whole_contract_sha256":contract["catalog_sha256"]}}
        return evidence_ref,plan
    def check_refused(self,change):
        ref,plan=self.fixture(change)
        with self.assertRaises(ValueError):U.Q.prospective_rollback_target(ref,plan)
    def test_full_prospective_binding_accepts_only_its_explicit_scope(self):
        ref,plan=self.fixture()
        result=U.Q.prospective_rollback_target(ref,plan)
        self.assertFalse(result["historical_loaded_configuration_attested"])
        self.assertFalse(result["legacy_discovery_resources_qualified"])
    def test_missing_original_pid_has_no_self_comparison_fallback(self):
        self.check_refused(lambda x:x["report"].pop("private_process_pid"))
    def test_empty_birth_is_not_an_actual_process_identity(self):
        def change(x):
            x["process"]["process"]["start_identity"]={}
            x["report"]["private_process"]["start_identity"]={}
            x["process_end"]["start_identity"]={}
        self.check_refused(change)
    def test_boolean_pid_cannot_equal_integer_pid(self):
        self.check_refused(lambda x:x["report"].update(private_process_pid=True))
    def test_private_process_changed_birth_is_refused(self):
        self.check_refused(lambda x:x["process_end"]["start_identity"].update(microseconds=5679))
    def test_loaded_image_inode_must_match_original_lsof(self):
        self.check_refused(lambda x:x["process"].update(lsof_original_hex=b"p1001\0\nftxt\0D0x1\0i1\0n/wrong\0\n".hex()))
    def test_producer_source_must_be_recorded_by_actual_probe(self):
        self.check_refused(lambda x:x["report"]["producer_source"].update(sha256="f"*64))
    def test_old_report_missing_bindings_is_not_upgraded_by_schema_guess(self):
        self.check_refused(lambda x:x["report"].update(schema="hepta.mac.rollback-target-probe-intent.v1"))
    def test_original_probe_failure_is_not_promoted(self):
        self.check_refused(lambda x:x["report"].update(status="FAILED"))
    def test_unretired_private_process_is_not_a_complete_probe(self):
        self.check_refused(lambda x:x["report"].update(original_private_process_group_retired=False))
    def test_native_discovery_must_begin_with_empty_parameters(self):
        self.check_refused(lambda x:x["transcript"][0]["request"].update(params={"cursor":"invented"}))
    def test_native_discovery_must_follow_original_cursor(self):
        self.check_refused(lambda x:x["transcript"][1]["request"].update(params={"cursor":"other"}))
    def test_native_response_boolean_id_does_not_match_integer(self):
        self.check_refused(lambda x:x["transcript"][0]["response"].update(id=True))
    def test_native_null_cursor_is_not_completion(self):
        self.check_refused(lambda x:x["transcript"][1]["response"]["result"].update(nextCursor=None))
    def test_native_repeated_cursor_is_refused(self):
        self.check_refused(lambda x:x["transcript"][1]["response"]["result"].update(nextCursor="opaque"))
    def test_manifest_read_must_use_original_catalog(self):
        self.check_refused(lambda x:x["transcript"][3]["request"]["params"]["arguments"].update(catalog_sha256="f"*64))
    def test_manifest_read_must_preserve_original_page_bound(self):
        self.check_refused(lambda x:x["transcript"][3]["request"]["params"]["arguments"].update(max_bytes=4096))
    def test_manifest_read_cannot_add_a_cursor(self):
        self.check_refused(lambda x:x["transcript"][3]["request"]["params"]["arguments"].update(cursor="invented"))
    def test_private_capture_digest_is_bound_to_original_report(self):
        ref,plan=self.fixture()
        evidence=json.loads(Path(ref["path"]).read_bytes())
        report_ref=evidence["originals"]["probe_report"]
        report=json.loads(Path(report_ref["path"]).read_bytes())
        report["captures"]["private-process-start.json"]={"path":"/wrong","sha256":"f"*64}
        evidence["originals"]["probe_report"]=write(Path(report_ref["path"]),U.encode(report))
        ref=write(Path(ref["path"]),U.encode(evidence))
        with self.assertRaises(ValueError):U.Q.prospective_rollback_target(ref,plan)

class GuardedRollbackCompletion(unittest.TestCase):
    """External review fixtures cannot relax candidate startup attestation."""
    def fixture(self,direction="rollback"):
        process={"pid":123,"euid":501,"ruid":501,"loaded_path":"/old/runtime",
                 "start_identity":{"kind":"darwin_proc_bsdinfo","seconds":123,"microseconds":4}}
        service={"target":"gui/501/fixture","state":"running","process":process,
                 "loaded_image":{"path":"/old/runtime","sha256":"b"*64}}
        plan={"operation_id":"owned-inert","resources":{"config":{"before":{"sha256":"a"*64},
              "after":{"sha256":"c"*64}}},"qualification":{"whole_contract_sha256":"d"*64,
              "baseline_whole_contract_sha256":"e"*64}}
        config="a"*64 if direction=="rollback" else "c"*64
        contract="e"*64 if direction=="rollback" else "d"*64
        document={"schema":"hepta.mac.runtime-upgrade.completion.v1","status":"verified",
            "binding":{"operation_id":"owned-inert","plan_sha256":"f"*64,"direction":direction},
            "configuration_binding_scope":"guarded_startup_and_observed_behavior",
            "rollback_target_evidence":{},"historical_loaded_configuration_attested":False,
            "current_loaded_configuration_directly_attested":False,
            "guarded_startup":{"configuration_sha256":config,"source_qualified_loader":True,
                "cooperating_writer_boundary_held":True,"process":process,
                "loaded_image":service["loaded_image"],"originals":[{}]},
            "ordinary_mcp":{"status":"passed","configuration_sha256":config,"whole_contract_sha256":contract,
                "process":process,"originals":[{}]},
            "client_registry":{"status":"matched","whole_contract_sha256":contract,
                "fresh_model_origin_calls_observed":True,"originals":[{}]},"loaded_configuration":{}}
        return document,plan,service
    def run_fixture(self,document,plan,service,direction):
        with patch.object(U.Q,"value",return_value=(document,{"sha256":"9"*64})), \
             patch.object(U.Q,"prospective_rollback_target",return_value={}), \
             patch.object(U.Q,"reference",return_value=(b"",{})), \
             patch.object(U.Q,"attestation",side_effect=ValueError("direct attestation absent")):
            return U.Q.complete({},plan,"f"*64,direction,service)
    def test_legacy_rollback_finish_is_reachable_with_guarded_current_startup(self):
        self.run_fixture(*self.fixture(),"rollback")
    def test_candidate_forward_still_requires_direct_startup_attestation(self):
        with self.assertRaisesRegex(ValueError,"direct attestation"):
            self.run_fixture(*self.fixture("forward"),"forward")
    def test_guarded_rollback_cannot_claim_a_direct_loaded_attestation(self):
        doc,plan,service=self.fixture();doc["current_loaded_configuration_directly_attested"]=True
        with self.assertRaises(ValueError):self.run_fixture(doc,plan,service,"rollback")
    def test_guarded_rollback_rejects_an_old_process_birth(self):
        doc,plan,service=self.fixture()
        doc["guarded_startup"]["process"]=copy.deepcopy(service["process"])
        doc["guarded_startup"]["process"]["start_identity"]["seconds"]=122
        with self.assertRaises(ValueError):self.run_fixture(doc,plan,service,"rollback")
    def test_guarded_rollback_rejects_another_loaded_image(self):
        doc,plan,service=self.fixture();doc["guarded_startup"]["loaded_image"]={"sha256":"0"*64}
        with self.assertRaises(ValueError):self.run_fixture(doc,plan,service,"rollback")

class CrossHostRejections(unittest.TestCase):
    """Offline boundary fixtures stop before a positive qualification is made."""
    def fixture(self):
        pins = {"worker_sha256": "1" * 64, "backend_sha256": "2" * 64, "catalog_sha256": "3" * 64}
        selection = dict(zip(U.Q.PIPELINE, (U.Q.PROFILE, "/offline/worker/source", "/offline/worker/producer/build.json",
                                            "4" * 64, "/offline/worker/cold.json", "5" * 64)))
        host = {"execution_mode": "operator", "ssh_target": "offline-worker", "allow_execute": True}
        profile = {**pins, **selection, "host": "worker", "working_directory": "/offline/worker/source",
                   "python_executable": "/offline/worker/python"}
        probe = {"hia_worker": profile, "hosts": {"worker": host}}
        controller = {"system": "Darwin", "machine": "arm64", "runtime_root": "/offline/controller/source",
                      "runtime_tree": "6" * 40, "runtime_binary": "/offline/controller/runtime", "runtime_binary_sha256": "7" * 64,
                      "configuration_sha256": "8" * 64, "transport_sha256": U.E.TRANSPORT_SHA256}
        worker = {"host": "worker", "root": profile["working_directory"], "python_executable": profile["python_executable"],
                  "host_policy_sha256": U.Q.sha(U.Q.canonical(host))}
        raw = {"observer_payload": b"offline source observer fixture, never executed",
               "preflight_implementation": b"offline qualification implementation fixture, never executed",
               "evidence_implementation": b"offline evidence implementation fixture, never executed",
               "source-before-owner.json": b'{"offline_unqualified":true}',
               "source-after-owner.json": b'{"offline_unqualified":true}'}
        refs = {name: {"path": name, "sha256": U.Q.sha(data)} for name, data in raw.items()}
        implementation = {"schema": "hepta.hia.cross-host-preflight-implementation.v1", "files": {
            "hia_candidate_cross_host.py": refs["preflight_implementation"]["sha256"],
            "hia_worker_source_observer.py": refs["observer_payload"]["sha256"],
            "hia_worker_source_evidence.py": refs["evidence_implementation"]["sha256"],
            "hia_candidate_preflight.py": U.E.SUPPORT_SHA256}}
        runtime = {"root": controller["runtime_root"], "commit": "9" * 40, "tree": controller["runtime_tree"],
                   "files": {"src/mcp/hia_tool_catalog.json": {"sha256": pins["catalog_sha256"]}}}
        candidate = {"source_pair": {"runtime_commit": "9" * 40, "hepta_commit": "a" * 40, "installation": pins},
                     "source": {"runtime": runtime, "hepta": {"tree": "b" * 40}}, "controller": controller, "worker": worker,
                     "qualification_implementation": implementation, "configuration_sha256": controller["configuration_sha256"],
                     "transport_sha256": U.E.TRANSPORT_SHA256, "controller_source_after_sha256": U.Q.sha(U.Q.canonical(runtime)),
                     "source_observation_id": "offline", "worker_selection": {"options": selection},
                     "source_observations": {name: refs[name]["sha256"] for name in
                                             ("source-before-owner.json", "source-after-owner.json")}}
        preflight = {"evidence": {"source_observations": copy.deepcopy(candidate["source_observations"])}}
        binary = {"path": controller["runtime_binary"], "sha256": controller["runtime_binary_sha256"]}
        return refs, candidate, preflight, probe, binary, raw

    def rejected(self, fixture, *, source=None, expected=""):
        refs, candidate, preflight, probe, binary, raw = fixture
        def reference(ref, cap=0):
            data = raw[ref["path"]]
            return data, {"path": ref["path"], "sha256": U.Q.sha(data)}
        # These replacements exercise only refusal boundaries. Every test
        # requires an exception; no source/owner fixture can produce a receipt.
        with patch.object(U.Q, "reference", side_effect=reference), \
             patch.object(U.E, "OBSERVER_SHA256", U.Q.sha(raw["observer_payload"])), \
             patch.object(U.Q, "CROSS_HOST_PREFLIGHT_SHA256", U.Q.sha(raw["preflight_implementation"])), \
             patch.object(U.Q, "CROSS_HOST_EVIDENCE_SHA256", U.Q.sha(raw["evidence_implementation"])), \
             patch.object(U.E, "source", side_effect=source or ValueError("actual complete source required")) as source_gate, \
             patch.object(U.E, "verify", side_effect=ValueError("actual original owner required")) as owner_gate:
            with self.assertRaisesRegex(ValueError, expected):
                U.Q.cross_host_source(refs, candidate, preflight, probe, binary, {})
        return source_gate, owner_gate

    def test_cross_host_evidence_is_a_closed_versioned_input_set(self):
        for refs in ({}, {"source-before-owner.json": {}}, {"source-before-owner.json": {}, "extra": {}}):
            with patch.object(U.Q, "reference") as read:
                with self.assertRaisesRegex(ValueError, "complete original v4"):
                    U.Q.cross_host_source(refs, {}, {}, {}, {}, {})
            read.assert_not_called()

    def test_different_controller_binary_or_platform_refused_before_remote_source(self):
        for key, value in (("runtime_binary_sha256", "f" * 64), ("runtime_binary", "/offline/another-runtime"),
                           ("system", "Linux"), ("machine", "x86_64")):
            fixture = self.fixture()
            fixture[1]["controller"][key] = value
            source, owner = self.rejected(fixture, expected="Mac controller")
            source.assert_not_called()
            owner.assert_not_called()

    def test_remote_source_cannot_be_renamed_to_controller_local_path(self):
        fixture = self.fixture()
        fixture[1]["worker"]["root"] = fixture[1]["controller"]["runtime_root"]
        source, owner = self.rejected(fixture, expected="configured host policy")
        source.assert_not_called()
        owner.assert_not_called()

    def test_source_host_or_python_substitution_refused(self):
        for key, value in (("host", "another-worker"), ("python_executable", "/offline/another-python")):
            fixture = self.fixture()
            fixture[1]["worker"][key] = value
            source, owner = self.rejected(fixture, expected="configured host policy")
            source.assert_not_called()
            owner.assert_not_called()

    def test_changed_host_policy_cannot_reuse_source_observation(self):
        fixture = self.fixture()
        fixture[3]["hosts"]["worker"]["ssh_target"] = "another-target"
        source, owner = self.rejected(fixture, expected="configured host policy")
        source.assert_not_called()
        owner.assert_not_called()

    def test_foreign_qualification_implementation_is_not_product_source(self):
        fixture = self.fixture()
        fixture[1]["qualification_implementation"]["files"]["hia_candidate_cross_host.py"] = "f" * 64
        source, owner = self.rejected(fixture, expected="implementation file identities")
        source.assert_not_called()
        owner.assert_not_called()

    def test_explicit_distinct_roles_still_require_real_complete_controller_source(self):
        fixture = self.fixture()
        source, owner = self.rejected(fixture, expected="actual complete source required")
        source.assert_called_once_with(fixture[1]["source"]["runtime"], root="/offline/controller/source",
                                      commit="9" * 40, tree="6" * 40)
        owner.assert_not_called()

    def test_controller_after_source_digest_cannot_be_missing_or_rebound(self):
        fixture = self.fixture()
        fixture[1]["controller_source_after_sha256"] = "f" * 64
        source, owner = self.rejected(fixture, source=lambda *a, **k: fixture[1]["source"]["runtime"],
                                      expected="controller source/catalog after")
        source.assert_called_once()
        owner.assert_not_called()

    def test_before_after_owner_original_bytes_are_pinned(self):
        fixture = self.fixture()
        fixture[1]["source_observations"]["source-before-owner.json"] = "f" * 64
        fixture[2]["evidence"]["source_observations"] = copy.deepcopy(fixture[1]["source_observations"])
        source, owner = self.rejected(fixture, source=lambda *a, **k: fixture[1]["source"]["runtime"],
                                      expected="original source-owner bytes differ")
        source.assert_called_once()
        owner.assert_not_called()

    def test_source_only_fixture_reaches_original_owner_verifier_and_cannot_pass(self):
        fixture = self.fixture()
        source, owner = self.rejected(fixture, source=lambda *a, **k: fixture[1]["source"]["runtime"],
                                      expected="actual original owner required")
        source.assert_called_once()
        owner.assert_called_once()
        bound = owner.call_args.args[1]
        self.assertEqual(bound["source_pair"], fixture[1]["source_pair"])
        self.assertEqual(bound["worker"], fixture[1]["worker"])
        self.assertEqual(bound["controller"], fixture[1]["controller"])
        self.assertEqual(bound["phase"], "before")
class LegacyObservationPolicy(unittest.TestCase):
    """Closed predecessor controls; no native service or production effects."""
    def profile(self):
        old, new = Policy.profile(self)
        old["hia_worker"]["catalog_sha256"] = U.Q.LEGACY_CATALOG
        old["hosts"]["x230"].update(platform="linux", ssh_target="old-configured-host",
                                     remote_state_dir="/owned/native-state")
        new["hosts"] = copy.deepcopy(old["hosts"])
        new["hia_legacy_observation"] = self.selection(old["hia_worker"])
        return old, new

    def selection(self, profile):
        return {"schema": "hepta.hia.legacy-observation-profile.v1",
                "profile": copy.deepcopy(profile), "profile_sha256": U.Q.sha(U.Q.canonical(profile))}

    def check(self, old, new):
        return U.Q.profile_delta(U.encode(old), U.encode(new))

    def test_only_exact_before_profile_can_add_observer(self):
        old, new = self.profile()
        before, after = U.encode(old), U.encode(new)
        with patch.object(U.P, "snapshot", side_effect=AssertionError("profile paths must not be opened")), \
             patch.object(U, "run_fixed", side_effect=AssertionError("service effects forbidden")):
            self.assertEqual(self.check(old, new), (old, new))
        self.assertEqual(U.encode(old), before)
        self.assertEqual(U.encode(new), after)

    def test_self_consistent_other_profile_is_not_original_authority(self):
        old, new = self.profile()
        changes = {"host": "rog", "python_executable": "/owned/other-python",
                   "working_directory": "/owned/other-source", "state_root": "/owned/other-state",
                   "artifact_roots": ["/owned/other-input"], "worker_sha256": "3" * 64,
                   "backend_sha256": "4" * 64, "timeout_seconds": 121, "memory_max_bytes": 1073741825}
        for key, value in changes.items():
            with self.subTest(field=key):
                changed = copy.deepcopy(new)
                profile = copy.deepcopy(old["hia_worker"])
                profile[key] = value
                changed["hia_legacy_observation"] = self.selection(profile)
                with self.assertRaises(ValueError): self.check(old, changed)

    def test_current_catalog_cannot_become_a_legacy_execution_selector(self):
        old, new = self.profile()
        old["hia_worker"]["catalog_sha256"] = new["hia_worker"]["catalog_sha256"]
        new["hia_legacy_observation"] = self.selection(old["hia_worker"])
        with self.assertRaises(ValueError): self.check(old, new)

    def test_existing_observer_is_preserved_on_a_later_upgrade(self):
        _, current = self.profile()
        next_config = copy.deepcopy(current)
        next_config["hia_worker"]["backend_sha256"] = "8" * 64
        self.check(current, next_config)
        self.assertEqual(current["hia_legacy_observation"], next_config["hia_legacy_observation"])

    def test_existing_observer_cannot_be_removed_or_rebound(self):
        _, old = self.profile()
        removed = copy.deepcopy(old)
        removed.pop("hia_legacy_observation")
        with self.assertRaises(ValueError): self.check(old, removed)
        changed = copy.deepcopy(old)
        profile = changed["hia_legacy_observation"]["profile"]
        profile["state_root"] = "/owned/another-original"
        changed["hia_legacy_observation"] = self.selection(profile)
        with self.assertRaises(ValueError): self.check(old, changed)

    def test_missing_or_wrong_complete_digest_is_refused(self):
        old, new = self.profile()
        for value in (None, "f" * 64, "A" * 64, ""):
            with self.subTest(digest=value):
                changed = copy.deepcopy(new)
                changed["hia_legacy_observation"]["profile_sha256"] = value
                with self.assertRaises(ValueError): self.check(old, changed)

    def test_selector_and_profile_reject_authority_extensions(self):
        old, new = self.profile()
        for level, key in (("selector", "allow_new_execution"), ("selector", "retained_evidence"),
                           ("profile", "allow_execute"), ("profile", "complete_pipeline_source_root"),
                           ("profile", "hia_legacy_observation")):
            with self.subTest(level=level, key=key):
                changed = copy.deepcopy(new)
                selected = changed["hia_legacy_observation"]
                (selected if level == "selector" else selected["profile"])[key] = True
                selected["profile_sha256"] = U.Q.sha(U.Q.canonical(selected["profile"]))
                with self.assertRaises(ValueError): self.check(old, changed)

    def test_missing_original_profile_field_is_refused(self):
        for key in U.Q.LEGACY_FIELDS:
            with self.subTest(field=key):
                old, new = self.profile()
                old["hia_worker"].pop(key)
                new["hia_legacy_observation"] = self.selection(old["hia_worker"])
                with self.assertRaises(ValueError): self.check(old, new)

    def test_unknown_schema_or_null_selector_is_refused(self):
        old, new = self.profile()
        for selected in (None, {}, {**new["hia_legacy_observation"], "schema": "unreviewed.v2"}):
            changed = copy.deepcopy(new)
            changed["hia_legacy_observation"] = selected
            with self.assertRaises(ValueError): self.check(old, changed)

    def test_original_host_destination_namespace_mode_and_permissions_are_fixed(self):
        old, new = self.profile()
        changes = {"ssh_target": "replacement-host", "remote_state_dir": "/owned/other-native-state",
                   "execution_mode": "isolated", "platform": "macos", "allow_execute": False,
                   "allow_write": True, "allow_pty": True, "allowed_read_path_prefixes": ["/"],
                   "allowed_write_path_prefixes": ["/"], "allowed_cwd_prefixes": ["/owned"]}
        for key, value in changes.items():
            with self.subTest(field=key):
                changed = copy.deepcopy(new)
                changed["hosts"]["x230"][key] = value
                with self.assertRaises(ValueError): self.check(old, changed)

    def test_original_controller_and_unrelated_policy_are_fixed(self):
        old, new = self.profile()
        for key, value in (("state_dir", "/another-controller"), ("new_policy", True)):
            changed = copy.deepcopy(new)
            changed[key] = value
            with self.assertRaises(ValueError): self.check(old, changed)

    def test_host_requires_its_complete_original_linux_binding(self):
        for field in ("platform", "ssh_target", "remote_state_dir", "execution_mode"):
            with self.subTest(missing=field):
                old, new = self.profile()
                old["hosts"]["x230"].pop(field)
                new["hosts"] = copy.deepcopy(old["hosts"])
                with self.assertRaises(ValueError): self.check(old, new)

    def test_revoked_original_host_requires_no_new_path_or_execution_authority(self):
        old, new = self.profile()
        old["hosts"]["x230"].update(allow_execute=False, allow_write=False, allow_pty=False,
            allowed_read_path_prefixes=[], allowed_write_path_prefixes=[], allowed_cwd_prefixes=[])
        new["hosts"] = copy.deepcopy(old["hosts"])
        new["hia_worker"].update(host="rog", state_root="/rog/worker-state", artifact_roots=["/rog/input"],
            working_directory="/rog/source", python_executable="/rog/python",
            complete_pipeline_source_root="/rog/source", complete_pipeline_source_manifest="/rog/manifest.json",
            complete_pipeline_source_cold_report="/rog/cold.json")
        self.check(old, new)
        self.assertEqual(new["hosts"]["x230"], old["hosts"]["x230"])

    def test_original_resource_bounds_and_numeric_types_are_checked(self):
        for key, value in (("timeout_seconds", True), ("timeout_seconds", 0), ("timeout_seconds", 3601),
                           ("memory_max_bytes", True), ("memory_max_bytes", 67108863),
                           ("memory_max_bytes", 17179869185), ("artifact_roots", ["/owned/input"] * 33)):
            with self.subTest(field=key, value=value):
                old, new = self.profile()
                old["hia_worker"][key] = value
                new["hia_legacy_observation"] = self.selection(old["hia_worker"])
                with self.assertRaises(ValueError): self.check(old, new)

    def test_original_paths_cannot_alias_source_state_or_include_controls(self):
        for key, value in (("state_root", "/"), ("state_root", "/owned/old"),
                           ("state_root", "/owned/old/nested"), ("working_directory", "/owned/worker-state/nested"),
                           ("python_executable", "/owned/../python"), ("artifact_roots", ["/owned/input\n"]),
                           ("artifact_roots", [None])):
            with self.subTest(field=key, value=value):
                old, new = self.profile()
                old["hia_worker"][key] = value
                new["hia_legacy_observation"] = self.selection(old["hia_worker"])
                with self.assertRaises(ValueError): self.check(old, new)

class FixedPredecessorObservationPolicy(unittest.TestCase):
    """Exact original request provenance; no production observation or admission."""

    def originals(self):
        path = ROOT / "src/mcp/hia_predecessor_8b880_requests_v1.json"
        raw = path.read_bytes()
        self.assertEqual(U.Q.sha(raw), U.Q.FIXED_PREDECESSOR_PROVENANCE_SHA256)
        return json.loads(raw)

    def selection(self):
        original = self.originals()
        return {"schema": "hepta.hia.fixed-predecessor-observation.v1",
                "profile": original["profile"], "profile_sha256": original["profile_sha256"],
                "request_provenance_sha256": U.Q.FIXED_PREDECESSOR_PROVENANCE_SHA256}

    def profile(self):
        old, new = LegacyObservationPolicy().profile()
        old["state_dir"] = new["state_dir"] = U.Q.FIXED_PREDECESSOR_CONTROLLER
        old["hosts"]["x230"].update(U.Q.FIXED_PREDECESSOR_HOST)
        new["hosts"] = copy.deepcopy(old["hosts"])
        new["hia_fixed_predecessor_observation"] = self.selection()
        return old, new

    def check(self, old, new):
        return U.Q.profile_delta(U.encode(old), U.encode(new))

    def test_fixed_original_is_independent_of_current_disk_worker(self):
        old, new = self.profile()
        self.assertNotEqual(old["hia_worker"], self.selection()["profile"])
        before, after = U.encode(old), U.encode(new)
        with patch.object(U.P, "snapshot", side_effect=AssertionError("no historical path may be opened")), \
             patch.object(U, "run_fixed", side_effect=AssertionError("no service effect")):
            self.assertEqual(self.check(old, new), (old, new))
        self.assertEqual(U.encode(old), before)
        self.assertEqual(U.encode(new), after)
        self.assertEqual(new["hia_legacy_observation"]["profile"], old["hia_worker"])

    def test_two_complete_original_requests_reproduce_their_native_digests(self):
        original = self.originals()
        self.assertEqual(len(original["records"]), 2)
        self.assertEqual({row["job_id"] for row in original["records"]},
                         {"1a1b77b4989-12894-b09", "1a1b5bb0042-12894-cb"})
        self.assertEqual(U.Q.sha(U.Q.canonical(original["profile"])),
                         U.Q.FIXED_PREDECESSOR_PROFILE_SHA256)
        for row in original["records"]:
            native, worker = json.loads(row["native_request_json"]), json.loads(row["worker_stdin"])
            self.assertEqual(U.Q.sha(row["native_request_json"].encode()), row["native_request_sha256"])
            self.assertEqual(U.Q.sha(row["worker_stdin"].encode()), row["worker_stdin_sha256"])
            self.assertEqual(worker["tool"], "hia_evaluate")
            self.assertEqual(worker["profile_sha256"], U.Q.FIXED_PREDECESSOR_PROFILE_SHA256)
            self.assertEqual(worker["catalog_sha256"], U.Q.FIXED_PREDECESSOR_CATALOG)
            binding = {key: native[key] for key in ("executable", "args", "cwd", "env",
                       "timeout_seconds", "nice", "cpu_quota_percent", "memory_max_bytes")}
            binding.update(host=row["native_record"]["host"], stdin=row["worker_stdin"])
            self.assertEqual(U.Q.sha(U.Q.canonical(binding)), row["request_digest"])
            self.assertEqual(row["request_digest"], native["request_digest"])
            self.assertEqual(row["job_id"], native["job_id"])
            self.assertNotIn("terminal_result", row)
            self.assertNotIn("cost", row)

    def test_every_self_consistently_rehashed_profile_change_is_refused(self):
        for key in U.Q.LEGACY_FIELDS:
            with self.subTest(field=key):
                old, new = self.profile()
                selected = new["hia_fixed_predecessor_observation"]
                value = selected["profile"][key]
                selected["profile"][key] = (value + ["/another"] if type(value) is list
                                            else value + 1 if type(value) is int else value + "-other")
                selected["profile_sha256"] = U.Q.sha(U.Q.canonical(selected["profile"]))
                with self.assertRaises(ValueError): self.check(old, new)

    def test_catalog_selectors_cannot_be_interchanged(self):
        old, new = self.profile()
        new["hia_legacy_observation"] = {key: value for key, value in self.selection().items()
                                         if key != "request_provenance_sha256"}
        new["hia_legacy_observation"]["schema"] = "hepta.hia.legacy-observation-profile.v1"
        with self.assertRaises(ValueError): self.check(old, new)
        old, new = self.profile()
        new["hia_fixed_predecessor_observation"]["profile"] = copy.deepcopy(old["hia_worker"])
        with self.assertRaises(ValueError): self.check(old, new)

    def test_wrong_provenance_or_profile_pin_is_refused(self):
        for key in ("request_provenance_sha256", "profile_sha256"):
            for value in (None, "", "0" * 64, "A" * 64, True):
                with self.subTest(field=key, value=value):
                    old, new = self.profile()
                    new["hia_fixed_predecessor_observation"][key] = value
                    with self.assertRaises(ValueError): self.check(old, new)

    def test_missing_selector_or_profile_fields_are_refused(self):
        for level, keys in (("selector", self.selection()), ("profile", U.Q.LEGACY_FIELDS)):
            for key in keys:
                with self.subTest(level=level, field=key):
                    old, new = self.profile()
                    target = new["hia_fixed_predecessor_observation"]
                    if level == "profile": target = target["profile"]
                    target.pop(key)
                    with self.assertRaises(ValueError): self.check(old, new)

    def test_unreviewed_requests_permissions_or_receipts_cannot_extend_selector(self):
        for level, key in (("selector", "requests"), ("selector", "original_job"),
                           ("selector", "historical_loaded_configuration_attested"),
                           ("selector", "budget_released"), ("selector", "allow_execute"),
                           ("selector", "terminal_consumer"), ("profile", "allow_execute"),
                           ("profile", "complete_pipeline_source_root")):
            with self.subTest(level=level, field=key):
                old, new = self.profile()
                selected = new["hia_fixed_predecessor_observation"]
                (selected if level == "selector" else selected["profile"])[key] = True
                with self.assertRaises(ValueError): self.check(old, new)

    def test_unknown_schema_null_or_nonobject_selector_is_refused(self):
        for selected in (None, {}, [], "selector", {**self.selection(), "schema": "unreviewed.v2"}):
            with self.subTest(selector=selected):
                old, new = self.profile()
                new["hia_fixed_predecessor_observation"] = selected
                with self.assertRaises(ValueError): self.check(old, new)

    def test_retained_fixed_selector_cannot_be_removed_or_rebound(self):
        _, old = self.profile()
        new = copy.deepcopy(old)
        self.check(old, new)
        new.pop("hia_fixed_predecessor_observation")
        with self.assertRaises(ValueError): self.check(old, new)
        new = copy.deepcopy(old)
        new["hia_fixed_predecessor_observation"]["profile"]["state_root"] += "-different"
        with self.assertRaises(ValueError): self.check(old, new)

    def test_original_host_identity_is_fixed_even_when_changed_on_both_sides(self):
        for key, value in (("platform", "macos"), ("execution_mode", "isolated"),
                           ("ssh_target", "replacement"), ("remote_state_dir", "/replacement")):
            with self.subTest(field=key):
                old, new = self.profile()
                old["hosts"]["x230"][key] = value
                new["hosts"] = copy.deepcopy(old["hosts"])
                with self.assertRaises(ValueError): self.check(old, new)

    def test_original_host_identity_fields_cannot_be_omitted(self):
        for key in U.Q.FIXED_PREDECESSOR_HOST:
            with self.subTest(field=key):
                old, new = self.profile()
                old["hosts"]["x230"].pop(key)
                new["hosts"] = copy.deepcopy(old["hosts"])
                with self.assertRaises(ValueError): self.check(old, new)

    def test_original_controller_namespace_is_fixed(self):
        for both in (False, True):
            old, new = self.profile()
            new["state_dir"] = "/private/other-controller"
            if both: old["state_dir"] = new["state_dir"]
            with self.assertRaises(ValueError): self.check(old, new)

    def test_revoked_old_execution_requires_no_new_permission(self):
        old, new = self.profile()
        old["hosts"]["x230"].update(allow_execute=False, allow_write=False, allow_pty=False,
                                   allowed_read_path_prefixes=[], allowed_write_path_prefixes=[],
                                   allowed_cwd_prefixes=[])
        new["hosts"] = copy.deepcopy(old["hosts"])
        new["hia_worker"].update(host="rog", state_root="/rog/worker-state", artifact_roots=["/rog/input"],
            working_directory="/rog/source", python_executable="/rog/python",
            complete_pipeline_source_root="/rog/source", complete_pipeline_source_manifest="/rog/manifest.json",
            complete_pipeline_source_cold_report="/rog/cold.json")
        self.check(old, new)
        self.assertEqual(new["hosts"]["x230"], old["hosts"]["x230"])

    def test_permissions_and_unrelated_policy_cannot_change(self):
        for key, value in (("allow_execute", False), ("allow_write", True),
                           ("allowed_read_path_prefixes", ["/"]), ("allow_pty", True)):
            with self.subTest(field=key):
                old, new = self.profile()
                new["hosts"]["x230"][key] = value
                with self.assertRaises(ValueError): self.check(old, new)

    def test_fixed_original_catalog_is_not_an_alias_of_61325(self):
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_8b880_v1.json").read_bytes()
        self.assertEqual(len(raw), 183835)
        self.assertEqual(U.Q.sha(raw), U.Q.FIXED_PREDECESSOR_CATALOG)
        self.assertNotEqual(U.Q.sha(raw), U.Q.LEGACY_CATALOG)
        catalog = json.loads(raw)
        self.assertEqual(len(catalog["tools"]), 11)
        self.assertNotIn("hia_slot_status", {row["name"] for row in catalog["tools"]})

if __name__=="__main__":
    unittest.main(verbosity=2)
