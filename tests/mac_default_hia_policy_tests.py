#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inert default-profile rejection controls; no service or native Worker runs.

All positive owner/source records below are explicitly synthetic test fixtures.
No production admission, installation report or native PASS is emitted.
"""
import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mac_runtime_upgrade", ROOT / "deploy/mac_runtime_upgrade.py")
U = importlib.util.module_from_spec(spec)
spec.loader.exec_module(U)
D, Q, P = U.D, U.Q, U.P

def module(path):
    value = types.ModuleType(path.stem)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), value.__dict__)
    return value

ORIGINALS = json.loads((ROOT / "tests/fixtures/mac_default_hia_originals.json").read_bytes())
def original(name, expected):
    row=ORIGINALS["files"][name]
    raw=base64.b64decode(row["content_base64"],validate=True)
    if len(raw)!=row["bytes"] or hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError("fixed original test support differs")
    value=types.ModuleType(name[:-3]);value.__file__=str(ROOT/"tests/fixtures"/name)
    exec(compile(raw,value.__file__,"exec"),value.__dict__)
    return value
E = original("hia_worker_source_evidence.py",D.OWNER_EVIDENCE_SHA256)
T = original("hia_agent_native_transport.py",D.TRANSPORT_SHA256)
O = module(ROOT / "deploy/mac_default_hia_source_observer.py")

def encode(value):
    return D.canonical(value) + b"\n"

def rpc(name, arguments, result, index=1):
    return {"request": {"jsonrpc": "2.0", "id": index, "method": "tools/call",
                       "params": {"name": name, "arguments": copy.deepcopy(arguments)}},
            "response": {"jsonrpc": "2.0", "id": index, "result": {
                "structuredContent": copy.deepcopy(result),
                "content": [{"type": "text", "text": encode(result).decode()}]}}}

def owner(request, stdout, job="source-fixture"):
    raw = encode(stdout)
    started = {"job": {**{k: request[k] for k in ("host", "executable", "args", "cwd", "idempotency_key")},
                      "id": job, "request_digest": E.request_digest(request),
                      "execution_mode": "operator", "launch_state": "launched"},
               "launch": {"backend": "systemd", "ok": True}, "reused": False,
               "local_record_pending": False, "audit_recorded": True}
    terminal = {"job_id": job, "state": "succeeded", "exit_code": 0, "timed_out": False, "cancelled": False,
        "output_complete": True, "output_durable": True, "terminal_publication_confirmed": True,
        "terminal_publication_protocol": 1, "launch_nonce": "a"*32, "audit_recorded": True,
        "log_bytes": {"stdout": {"seen": len(raw), "stored": len(raw)}, "stderr": {"seen": 0, "stored": 0}},
        "log_errors": {"stdout": None, "stderr": None},
        "log_synced": {"stdout": True, "stderr": True}, "log_truncated": {"stdout": False, "stderr": False}}
    reference = {"host": request["host"], "job_id": job}
    pages = []
    for start in range(0, max(1, len(raw)), E.PAGE_BYTES):
        chunk = raw[start:start+E.PAGE_BYTES]
        args = {**reference, "stdout_offset": start, "stderr_offset": 0, "limit": E.PAGE_BYTES}
        value = {"job_id": job, "audit_recorded": True,
            "stdout": {"offset": start, "next_offset": start+len(chunk), "size": len(raw),
                       "eof": start+len(chunk) == len(raw), "bytes_hex": chunk.hex()},
            "stderr": {"offset": 0, "next_offset": 0, "size": 0, "eof": True, "bytes_hex": ""}}
        pages.append(rpc("process_read", args, value, len(pages)+3))
    return {"schema": "hepta.mac.default12-source-owner.v1", "request": request,
        "request_digest": E.request_digest(request), "start": rpc("process_start", request, started),
        "statuses": [], "terminal_before": rpc("process_status", reference, terminal, 2),
        "pages": pages, "terminal_after": rpc("process_status", reference, terminal, len(pages)+4),
        "stdout_sha256": D.sha(raw), "stderr_sha256": D.sha(b"")}

def domain(status="completed", result=None, operation=None):
    value = {"contract_version": "hepta.hia.agent-native.v1", "status": status,
             "request_id": "r-"+"b"*64, "result": result or {}}
    if operation is not None:
        value["operation"] = operation
        value["request_id"] = "hia_" + operation["request_sha256"]
    return value

class Fixtures:
    def __init__(self, root):
        self.root, self.counter = root, 0
    def put(self, name, value, raw=False):
        target = self.root / name
        data = value if raw else encode(value)
        target.write_bytes(data); target.chmod(0o600)
        return {"path": str(target), "sha256": D.sha(data)}
    def profiles(self):
        hosts = {name: {"platform":"linux", "execution_mode":"operator", "allow_execute":True,
            "allow_write":True, "allowed_read_path_prefixes":["/owned"],
            "allowed_write_path_prefixes":["/owned"], "ssh_target":name+"-inert"}
            for name in ("ai395","desktop","mac","main","pocket4","rog","x230")}
        worker = {"host":"x230","working_directory":"/owned/old","python_executable":"/owned/old-python",
            "state_root":"/owned/worker-state","artifact_roots":["/owned/input"],
            "timeout_seconds":120,"memory_max_bytes":1024**3,
            "worker_sha256":"1"*64,"backend_sha256":"2"*64,"catalog_sha256":"3"*64}
        old = {"state_dir":"/owned/controller-state","hosts":hosts,"controller_workspace_roots":["/"],"hia_worker":worker}
        new = copy.deepcopy(old)
        new["hia_worker"].update(working_directory="/owned/installed-hepta",
            python_executable="/owned/installed-python", native_helpers_manifest="/owned/helpers/native-helpers.json",
            native_helpers_sha256="4"*64)
        return old, new
    def helpers(self, profile):
        document, records, rows = {"helpers":{}}, {}, []
        for number, (selector, schema) in enumerate(D.HELPERS.items(), 1):
            image = b"INERT NON-EXECUTABLE HELPER " + str(number).encode()
            source_sha = str(number+4)*64
            manifest = {"schema":schema,"compiler_sha256":"e"*64,"source_sha256":source_sha,
                        "image_path":"image.bin","image_sha256":D.sha(image)}
            manifest_ref = self.put("helper-"+str(number)+".json",manifest)
            image_ref = self.put("helper-"+str(number)+".bin",image,True)
            remote = "/owned/helpers/"+str(number)+"/manifest.json"
            document["helpers"][selector] = {"worker_manifest_path":remote,"manifest":manifest_ref,"image":image_ref}
            rows.append({"selector":selector,"manifest_path":remote,"manifest_sha256":manifest_ref["sha256"]})
            records[selector] = {**manifest,"manifest_sha256":manifest_ref["sha256"],"worker_manifest_path":remote,
                                 "worker_image_path":"/owned/helpers/"+str(number)+"/image.bin"}
        document["native_helpers_manifest"] = self.put("bundle.json",{
            "schema":"hepta.hia.native-helpers.v1","abi":"hia-byte-six-argument-v1",
            "target":"linux-x86_64-lp64","helpers":rows})
        profile["native_helpers_sha256"] = document["native_helpers_manifest"]["sha256"]
        return document, records
    def source(self, root, blobs):
        files, physical = {}, {}
        for number, (name, raw) in enumerate(sorted(blobs.items()), 1):
            files[name] = copy.deepcopy(raw) if type(raw) is dict else {
                "mode":"100644","source_mode":"0644","git_blob":E.object_id("blob",raw),
                "size":len(raw),"sha256":D.sha(raw)}
            row=files[name]
            physical[name] = {"path":root+"/"+name,"device":1,"inode":100+number,"bytes":row["size"],
                "mtime_ns":1,"ctime_ns":1,"uid":os.geteuid(),"mode":0o644,"links":1,"sha256":row["sha256"]}
        tree = E.tree_id(files)
        commit_raw = ("tree "+tree+"\nauthor Inert Control <fixture@example.invalid> 1 +0000\n"
                      "committer Inert Control <fixture@example.invalid> 1 +0000\n\ninert source control\n").encode()
        source = {"root":root,"commit":E.object_id("commit",commit_raw),"tree":tree,"commit_hex":commit_raw.hex(),
                  "clean":True,"file_count":len(files),"total_bytes":sum(x["size"] for x in files.values()),
                  "files_sha256":D.sha(D.canonical(files)),"files":files}
        return source, {"root":{"device":1,"inode":12,"bytes":4096,"mtime_ns":1,"ctime_ns":1,
                               "uid":os.geteuid(),"mode":0o700,"links":2},"files":physical}
    def source_fixture(self):
        old, new = self.profiles()
        profile = new["hia_worker"]
        helper_document, helper_records = self.helpers(profile)
        catalog = b'{"fixture":"inert source"}\n'
        profile["catalog_sha256"] = D.sha(catalog)
        h, hp = self.source(profile["working_directory"], {
            "tools/hia_candidate_preflight.py":ORIGINALS["preflight_source_identity"],
            "tools/hia_agent_native_transport.py":base64.b64decode(ORIGINALS["files"]["hia_agent_native_transport.py"]["content_base64"],validate=True),
            "hepta/hia_agent_worker.py":b"# inert source fixture, never executed\n",
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json":catalog})
        r, rp = self.source("/owned/installed-runtime", {
            "deploy/mac_default_hia_source_observer.py":(ROOT/"deploy/mac_default_hia_source_observer.py").read_bytes(),
            "deploy/mac_default_hia_probe.py":(ROOT/"deploy/mac_default_hia_probe.py").read_bytes()})
        inventory = {name:row["sha256"] for name,row in h["files"].items()}
        profile["worker_sha256"] = D.sha(D.canonical(inventory))
        pair = {"hepta_commit":h["commit"],"runtime_commit":r["commit"],
                "installation":{name:profile[name] for name in D.PINS}}
        probe = copy.deepcopy(new); probe["state_dir"]="/owned/probe-controller"
        probe["hia_worker"]["state_root"]="/owned/probe-worker"
        config_ref = self.put("probe-config.json",probe)
        candidate = {"schema":"hepta.hia.unified-candidate.v2","source_qualified":True,"worker_matches_commit":True,
            "preflight_tool_sha256":D.PREFLIGHT_SHA256,"transport_sha256":D.TRANSPORT_SHA256,
            "source_pair":pair,"source_pair_sha256":D.sha(D.canonical(pair)),
            "source":{"hepta":{"root":h["root"],"commit":h["commit"],"clean":True,"changes":[]},
                      "runtime":{"root":r["root"],"commit":r["commit"],"clean":True,"changes":[]}},
            "worker_source_files":inventory,"configuration_sha256":config_ref["sha256"],
            "input_configuration_sha256":config_ref["sha256"],
            "worker_profile_sha256":D.sha(D.canonical(probe["hia_worker"])),
            "worker_selection":{"schema":"hepta.hia.worker-selection.v1",
                                "options":{key:profile[key] for key in D.SELECTION}}}
        candidate_ref=self.put("candidate.json",candidate)
        candidate_meta=P.snapshot(candidate_ref["path"],16*1024*1024)[1]
        document={"source_observer":{"path":str(ROOT/"deploy/mac_default_hia_source_observer.py"),
                                    "sha256":D.SOURCE_OBSERVER_SHA256},
                  "source_observations":{},"execution_report":{"path":"/unused","sha256":"9"*64},
                  "preflight_sha256":"8"*64,"ordered_sessions":[]}
        custodies = {}
        for phase in ("before","after"):
            binding={"schema":"hepta.mac.default12-source-binding.v1","phase":phase,"observation_id":"inert-control",
                "host":profile["host"],"python_executable":profile["python_executable"],
                "hepta_root":h["root"],"runtime_root":r["root"],"source_pair":pair,
                "source_trees":{"hepta":h["tree"],"runtime":r["tree"]},"candidate_path":"/owned/candidate.json",
                "candidate_sha256":candidate_ref["sha256"],"configuration_path":"/owned/probe-config.json",
                "configuration_sha256":config_ref["sha256"],"worker_profile_sha256":candidate["worker_profile_sha256"],
                "output_directory":"/owned/evidence-"+phase}
            paths={"candidate":(binding["candidate_path"],candidate_ref["sha256"]),
                   "configuration":(binding["configuration_path"],config_ref["sha256"]),
                   "python":(profile["python_executable"],"d"*64),
                   "native_helpers":(profile["native_helpers_manifest"],profile["native_helpers_sha256"])}
            for selector, item in helper_records.items():
                paths[selector+":manifest"]=(item["worker_manifest_path"],item["manifest_sha256"])
                paths[selector+":image"]=(item["worker_image_path"],item["image_sha256"])
            inputs={name:{"path":path,"sha256":digest,"device":1,"inode":1000+number,"bytes":1,
                    "mtime_ns":1,"ctime_ns":1,"uid":os.geteuid(),"mode":0o755 if name=="python" else 0o600,"links":1}
                    for number,(name,(path,digest)) in enumerate(sorted(paths.items()))}
            custody={"schema":"hepta.mac.default12-source-custody.v1","status":"observed","binding":binding,
                "sources":{"hepta":h,"runtime":r},"physical":{"hepta":hp,"runtime":rp},"inputs":inputs,
                "complete_source_after_sha256":D.sha(D.canonical({"sources":{"hepta":h,"runtime":r},"physical":{"hepta":hp,"runtime":rp}})),
                "original_load_candidate_before_and_after":True,"production_deployed":False,"execution_qualified":False}
            custodies[phase]=copy.deepcopy(custody)
        self.refresh_source(document,custodies)
        document["ordered_sessions"]=[
            {"phase":"source_before","job_id":"source-before","started_monotonic_ns":1,"completed_monotonic_ns":2},
            {"phase":"worker_execution","report_sha256":"9"*64,"started_monotonic_ns":3,"completed_monotonic_ns":4},
            {"phase":"controller_discovery","preflight_sha256":"8"*64,"started_monotonic_ns":5,"completed_monotonic_ns":6},
            {"phase":"source_after","job_id":"source-after","started_monotonic_ns":7,"completed_monotonic_ns":8}]
        return document,candidate,candidate_meta,probe,helper_records,custodies
    def refresh_source(self,document,custodies):
        for phase,custody in custodies.items():
            binding=custody["binding"];ref=self.put("custody-"+phase+".json",custody)
            request={"host":binding["host"],"executable":binding["python_executable"],
                "args":["-I","-B",binding["runtime_root"]+"/deploy/mac_default_hia_source_observer.py",
                        D.canonical(binding).decode()],"cwd":binding["hepta_root"],"env":{},
                "timeout_seconds":120,"memory_max_bytes":1024**3,"nice":10,
                "idempotency_key":"hia-default-source-"+binding["observation_id"]+"-"+phase}
            stdout={"schema":custody["schema"],"status":"observed","phase":phase,
                "source_pair_sha256":D.sha(D.canonical(binding["source_pair"])),
                "candidate_sha256":binding["candidate_sha256"],"configuration_sha256":binding["configuration_sha256"],
                "custody_sha256":ref["sha256"],"custody_bytes":len(Path(ref["path"]).read_bytes()),
                "production_deployed":False,"execution_qualified":False}
            original=owner(request,stdout,"source-"+phase)
            document["source_observations"][phase]={"custody":ref,"owner":self.put("owner-"+phase+".json",original)}

class DefaultProfile(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="default-policy-",dir=ROOT/"tests")
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.root.chmod(0o700)
        self.f=Fixtures(self.root)
    def test_current_original_owner_and_transport_form_one_reviewed_source_closure(self):
        transport = ORIGINALS["files"]["hia_agent_native_transport.py"]
        owner = ORIGINALS["files"]["hia_worker_source_evidence.py"]
        transport_raw = base64.b64decode(transport["content_base64"], validate=True)
        owner_raw = base64.b64decode(owner["content_base64"], validate=True)
        self.assertEqual(len(transport_raw), transport["bytes"])
        self.assertEqual(len(owner_raw), owner["bytes"])
        self.assertEqual(hashlib.sha256(transport_raw).hexdigest(), transport["sha256"])
        self.assertEqual(hashlib.sha256(owner_raw).hexdigest(), owner["sha256"])
        self.assertEqual(owner["sha256"], D.OWNER_EVIDENCE_SHA256)
        self.assertEqual(transport["sha256"], D.TRANSPORT_SHA256)
        self.assertEqual(E.TRANSPORT_SHA256, D.TRANSPORT_SHA256)
        reference = self.f.put("current-owner.py", owner_raw, True)
        originals = {}
        admitted = D.known_module(reference, D.OWNER_EVIDENCE_SHA256,
                                  "current_owner", originals)
        self.assertEqual(admitted.TRANSPORT_SHA256, D.TRANSPORT_SHA256)
        self.assertEqual(set(originals), {"current_owner"})
    def test_retired_owner_source_refuses_before_module_evaluation(self):
        current = base64.b64decode(
            ORIGINALS["files"]["hia_worker_source_evidence.py"]["content_base64"],
            validate=True)
        declaration = ('TRANSPORT_SHA256 = "' + D.TRANSPORT_SHA256 + '"').encode()
        self.assertEqual(current.count(declaration), 1)
        retired = current.replace(declaration,
            b'TRANSPORT_SHA256 = "fee7fe26e6f8c52570d678d75572f494e33975deb36fb026f22ae16a8b2d5149"')
        self.assertEqual(hashlib.sha256(retired).hexdigest(),
                         "2160ac9fbb31a56cb9e3badc21d1d60ce98e95a200efc776fc53ae66f5af8846")
        reference = self.f.put("retired-owner.py", retired, True)
        with patch.object(D.types, "ModuleType",
                          side_effect=AssertionError("retired source was evaluated")):
            with self.assertRaisesRegex(ValueError, "implementation pin differs"):
                D.known_module(reference, D.OWNER_EVIDENCE_SHA256,
                               "retired_owner", {})
    def test_upgrade_identity_binds_all_seven_helpers_before_any_entry_action(self):
        expected={"mac_runtime_upgrade.py","mac_private_config_observer.py","mcp_tool_contract.py",
                  "mac_runtime_upgrade_policy.py","mac_default_hia_policy.py",
                  "mac_default_hia_source_observer.py","mac_default_hia_probe.py",
                  "hia_worker_source_evidence.py"}
        self.assertEqual(set(U.identity()),expected)
        for name,digest in U.identity().items():
            self.assertEqual(hashlib.sha256((ROOT/"deploy"/name).read_bytes()).hexdigest(),digest)
        copied=self.root/"pinned-upgrade";copied.mkdir(mode=0o700)
        for name in expected:
            destination=copied/name;destination.write_bytes((ROOT/"deploy"/name).read_bytes())
            destination.chmod(0o644)
        for name in ("mac_default_hia_policy.py","mac_default_hia_source_observer.py","mac_default_hia_probe.py"):
            with self.subTest(helper=name):
                path=copied/name;raw=path.read_bytes()
                path.write_bytes(raw+b"\n# altered captured helper\n")
                try:
                    with self.assertRaisesRegex(ValueError,"helper source pin differs"):
                        module(copied/"mac_runtime_upgrade.py")
                finally:
                    path.write_bytes(raw)
    def test_default_route_keeps_all_seven_hosts_and_original_state_policy(self):
        old,new=self.f.profiles();before=copy.deepcopy(old)
        actual=D.profile_delta(encode(old),encode(new))
        self.assertEqual(actual,(old,new));self.assertEqual(old,before)
        self.assertEqual(set(new["hosts"]),{"ai395","desktop","mac","main","pocket4","rog","x230"})
    def test_implicit_or_unknown_route_cannot_promote_default_to_pipeline(self):
        old,new=self.f.profiles()
        for request in ({},{"hia_upgrade_profile":"unknown"}):
            with self.subTest(request=request),self.assertRaises(ValueError):
                Q.qualify(request,encode(old),encode(new),{"sha256":"a"*64})
    def test_mixed_or_missing_native_selection_refused(self):
        old,new=self.f.profiles()
        for field,value in (("complete_pipeline_source_profile",Q.PROFILE),("selfhost_compiler_manifest","/owned/m"),
                            ("unknown","x"),("native_helpers_sha256",None)):
            with self.subTest(field=field):
                changed=copy.deepcopy(new);changed["hia_worker"][field]=value
                with self.assertRaises(ValueError):D.profile_delta(encode(old),encode(changed))
    def test_every_immutable_worker_field_refuses_migration_or_widening(self):
        old,new=self.f.profiles()
        for field,value in (("host","rog"),("state_root","/owned/other"),
            ("artifact_roots",["/owned/input","/owned/extra"]),("timeout_seconds",121),
            ("memory_max_bytes",1024**3+1),("timeout_seconds",True)):
            with self.subTest(field=field,value=value):
                changed=copy.deepcopy(new);changed["hia_worker"][field]=value
                with self.assertRaises(ValueError):D.profile_delta(encode(old),encode(changed))
    def test_other_host_permissions_and_top_level_configuration_cannot_change(self):
        old,new=self.f.profiles()
        for field in ("allow_execute","allow_write","allowed_read_path_prefixes"):
            changed=copy.deepcopy(new);changed["hosts"]["rog"][field]=None
            with self.subTest(field=field),self.assertRaises(ValueError):D.profile_delta(encode(old),encode(changed))
        new["state_dir"]="/owned/different"
        with self.assertRaises(ValueError):D.profile_delta(encode(old),encode(new))
    def test_source_and_interpreter_cannot_alias_mutable_worker_state(self):
        old,new=self.f.profiles()
        for field in ("working_directory","python_executable","native_helpers_manifest"):
            changed=copy.deepcopy(new);changed["hia_worker"][field]=new["hia_worker"]["state_root"]+"/installed"
            with self.subTest(field=field),self.assertRaises(ValueError):D.profile_delta(encode(old),encode(changed))
    def test_read_only_or_protected_selected_host_is_refused(self):
        for key,value in (("allow_write",False),("allow_execute",False),
                          ("protected_path_prefixes",["/owned/installed-hepta"])):
            old,new=self.f.profiles();old["hosts"]["x230"][key]=value;new["hosts"]["x230"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):D.profile_delta(encode(old),encode(new))
    def test_paths_with_dot_components_or_control_characters_refused(self):
        old,new=self.f.profiles()
        for path in ("/owned/./source","/owned/a/../source","/owned/source\nother","/owned//source"):
            changed=copy.deepcopy(new);changed["hia_worker"]["working_directory"]=path
            with self.subTest(path=path),self.assertRaises(ValueError):D.profile_delta(encode(old),encode(changed))
    def test_all_three_manifest_and_image_bytes_are_required(self):
        _,new=self.f.profiles();doc,expected=self.f.helpers(new["hia_worker"])
        observed=D.helpers(doc,new["hia_worker"],{})
        self.assertEqual(observed,expected)
        original=next(iter(doc["helpers"].values()))["image"]
        Path(original["path"]).write_bytes(b"different")
        with self.assertRaises(ValueError):D.helpers(doc,new["hia_worker"],{})
    def test_coupled_bundle_pin_cannot_authorize_another_selector_or_helper_schema(self):
        _,new=self.f.profiles();doc,_=self.f.helpers(new["hia_worker"])
        bundle=json.loads(Path(doc["native_helpers_manifest"]["path"]).read_bytes())
        bundle["helpers"][0]["selector"]="UNKNOWN"
        doc["native_helpers_manifest"]=self.f.put("bundle.json",bundle)
        new["hia_worker"]["native_helpers_sha256"]=doc["native_helpers_manifest"]["sha256"]
        with self.assertRaises(ValueError):D.helpers(doc,new["hia_worker"],{})
    def test_helper_alias_or_missing_original_is_refused(self):
        _,new=self.f.profiles();doc,_=self.f.helpers(new["hia_worker"])
        selected=next(iter(doc["helpers"].values()));selected["worker_manifest_path"]="/owned/foreign"
        with self.assertRaises(ValueError):D.helpers(doc,new["hia_worker"],{})
    def test_source_owner_roundtrip_requires_all_original_bytes(self):
        request={"host":"x230","executable":"/owned/python","args":["-I","-B","source.py"],
                 "cwd":"/owned","env":{},"timeout_seconds":120,"memory_max_bytes":1024**3,"nice":10,"idempotency_key":"fixture"}
        output={"fixture":"not an installation admission","padding":"x"*18000}
        row=owner(request,output)
        self.assertEqual(D.source_owner(row,request,output,E)["job_id"],"source-fixture")
        row["pages"]=row["pages"][:-1]
        with self.assertRaises(ValueError):D.source_owner(row,request,output,E)
    def test_unknown_cancelled_incomplete_and_changed_nonce_source_terminal_refuse(self):
        request={"host":"x230","executable":"/owned/python","args":[],"cwd":"/owned","env":{},
                 "timeout_seconds":120,"memory_max_bytes":1024**3,"nice":10,"idempotency_key":"fixture"}
        for field,value in (("state","unknown"),("cancelled",True),("output_complete",False),("launch_nonce","f"*32)):
            row=owner(request,{"fixture":True})
            result=row["terminal_after"]["response"]["result"]["structuredContent"];result[field]=value
            row["terminal_after"]["response"]["result"]["content"][0]["text"]=encode(result).decode()
            with self.subTest(field=field),self.assertRaises(ValueError):
                D.source_owner(row,request,{"fixture":True},E)
    def test_source_start_unknown_or_different_request_refuses_even_success_terminal(self):
        request={"host":"x230","executable":"/owned/python","args":[],"cwd":"/owned","env":{},
                 "timeout_seconds":120,"memory_max_bytes":1024**3,"nice":10,"idempotency_key":"fixture"}
        for field,value in (("launch_state","launch_unknown"),("host","another"),("executable","/other")):
            row=owner(request,{"fixture":True})
            result=row["start"]["response"]["result"]["structuredContent"];result["job"][field]=value
            row["start"]["response"]["result"]["content"][0]["text"]=encode(result).decode()
            with self.subTest(field=field),self.assertRaises(ValueError):D.source_owner(row,request,{"fixture":True},E)
    def test_accepted_to_completed_uses_original_resolver(self):
        operation={"host":"x230","job_id":"fixture","request_sha256":"a"*64}
        arguments={"section":"manifest"}
        records=[rpc("hia_describe",arguments,domain("accepted",operation=operation),1),
                 rpc("hia_describe",arguments,domain(result={"fixture":True}),2)]
        calls,_=D.replay_calls(records,T)
        self.assertEqual(len(calls),1);self.assertEqual(calls[0]["response"]["status"],"completed")
    def test_changed_original_pending_owner_is_refused(self):
        args={"section":"manifest"};operation={"host":"x230","job_id":"fixture","request_sha256":"a"*64}
        records=[rpc("hia_describe",args,domain("accepted",operation=operation),1),
                 rpc("hia_describe",args,domain("accepted",operation={**operation,"job_id":"other"}),2)]
        with self.assertRaises(T.MCPTransportFailure):D.replay_calls(records,T)
    def test_unresolved_unknown_cannot_become_completed_evidence(self):
        row=domain("unknown",operation={"host":"x230","job_id":"fixture","request_sha256":"a"*64})
        row["error"]={"code":"HIA_OPERATION_UNKNOWN","phase":"runtime_observation","retry_action":"observe_original"}
        with self.assertRaises(ValueError):D.replay_calls([rpc("hia_describe",{"section":"manifest"},row)],T)
    def test_ambiguous_typed_envelopes_and_boolean_rpc_identity_refuse(self):
        for bad_id in (False,None):
            record=rpc("hia_describe",{"section":"manifest"},domain())
            record["response"]["id"]=bad_id
            with self.subTest(id=bad_id),self.assertRaises(ValueError):D.replay_calls([record],T)
        record=rpc("hia_describe",{"section":"manifest"},domain())
        record["response"]["result"]["content"][0]["text"]=encode(domain("unknown")).decode()
        with self.assertRaises(ValueError):D.replay_calls([record],T)
    def test_actual_stale_adopt_iserror_envelope_is_only_an_explicit_business_refusal(self):
        rejected={"contract_version":"hepta.hia.agent-native.v1","status":"rejected","request_id":"r-"+"b"*64,
                  "error":{"code":"E_HIA_GENERATION_STALE","phase":"adoption","retry_action":"refresh_context"}}
        row=rpc("hia_adopt",{"fixture":"stale request"},rejected)
        row["response"]["result"]["isError"]=True
        with self.assertRaises(ValueError):D.replay_calls([row],T)
        calls,_=D.replay_calls([row],T,allow_stale_refusal=True)
        self.assertEqual(calls[0]["response"],rejected)
        for field,value in (("tool","hia_describe"),("contract_version","foreign"),
                            ("code","E_OTHER"),("phase","execution"),
                            ("retry_action","retry")):
            changed_domain=copy.deepcopy(rejected)
            tool="hia_adopt"
            if field=="tool":tool=value
            elif field=="contract_version":changed_domain[field]=value
            else:changed_domain["error"][field]=value
            changed_row=rpc(tool,{"fixture":"stale request"},changed_domain)
            changed_row["response"]["result"]["isError"]=True
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,"error flag contradicts"):
                D.replay_calls([changed_row],T,allow_stale_refusal=True)
        changed=copy.deepcopy(row);changed["response"]["result"].pop("structuredContent")
        changed["response"]["result"]["content"]=[{"type":"text","text":"not a typed HIA response"}]
        with self.assertRaises(ValueError):D.replay_calls([changed],T,allow_stale_refusal=True)
    def test_typed_unknown_resolves_only_same_owner_without_contradictory_wire_error(self):
        operation={"host":"x230","job_id":"fixture","request_sha256":"a"*64}
        unknown=domain("unknown",operation=operation)
        unknown["error"]={"code":"HIA_OPERATION_UNKNOWN","phase":"runtime_observation","retry_action":"observe_original"}
        args={"section":"manifest"}
        row=rpc("hia_describe",args,unknown,2)
        records=[rpc("hia_describe",args,domain("accepted",operation=operation),1),
                 row,rpc("hia_describe",args,domain(result={"fixture":True}),3)]
        calls,_=D.replay_calls(records,T)
        self.assertEqual(len(calls),1);self.assertEqual(calls[0]["response"]["status"],"completed")
        row["response"]["result"]["isError"]=True
        with self.assertRaisesRegex(ValueError,"error flag contradicts"):
            D.replay_calls(records,T)
    def test_iserror_cannot_authorize_completed_or_pending_domain_results(self):
        operation={"host":"x230","job_id":"fixture","request_sha256":"a"*64}
        args={"section":"manifest"}
        for status in ("completed","accepted","unknown"):
            with self.subTest(status=status):
                value=domain(status,operation=operation if status!="completed" else None)
                if status=="unknown":
                    value["error"]={"code":"HIA_OPERATION_UNKNOWN","phase":"runtime_observation","retry_action":"observe_original"}
                first=rpc("hia_describe",args,value,1);first["response"]["result"]["isError"]=True
                records=[first] if status=="completed" else [first,rpc("hia_describe",args,domain(),2)]
                with self.assertRaisesRegex(ValueError,"error flag contradicts"):
                    D.replay_calls(records,T,allow_stale_refusal=True)
    def test_native_slot_requires_full_request_digest_and_exact_three_source_pins(self):
        _,new=self.f.profiles();_,helpers=self.f.helpers(new["hia_worker"])
        args={"request_key":"fixture-slot","catalog_sha256":"3"*64,"target_slot":"fixture"}
        observed={"observation_scope":"original_request","execution_authority_granted":False,"is_formal_proof":False}
        for key,selector in (("journal","HEPTA_HIA_AGENT_JOURNAL_MANIFEST"),
                             ("slot_ledger","HEPTA_HIA_SLOT_LEDGER_MANIFEST")):
            observed[key]={name:helpers[selector][name] for name in ("schema","source_sha256","image_sha256","manifest_sha256")}
        observed["journal"].update(tool_ordinal=13,stage=5,action=1,request_digest="b"*64,state_sha256="c"*64)
        observed["slot_ledger"].update(opcode=2,receipt_sha256="d"*64)
        call={"tool":"hia_slot_status","arguments":args,"response":domain(result={
            **args,"native_observation":observed,"snapshot_is_adoption_authority":False})}
        D.native_slot(call,helpers)
        for key,value in (("request_digest","b"*63),("tool_ordinal",12),("stage",4),("action",True),
                          ("source_sha256","f"*64),("manifest_sha256","f"*64)):
            changed=copy.deepcopy(call);changed["response"]["result"]["native_observation"]["journal"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):D.native_slot(changed,helpers)
    def test_complete_source_before_after_owner_maps_are_consumed(self):
        doc,candidate,meta,probe,helpers,_=self.f.source_fixture()
        result=D.source_observations(doc,candidate,meta,probe,{},E,helpers)
        self.assertEqual(set(result["owners"]),{"before","after"})
        self.assertNotEqual(result["owners"]["before"]["job_id"],result["owners"]["after"]["job_id"])
    def test_same_bytes_replacement_in_full_source_domain_is_refused(self):
        doc,candidate,meta,probe,helpers,custodies=self.f.source_fixture()
        after=custodies["after"];row=next(iter(after["physical"]["hepta"]["files"].values()))
        row["inode"]+=1
        after["complete_source_after_sha256"]=D.sha(D.canonical({"sources":after["sources"],"physical":after["physical"]}))
        self.f.refresh_source(doc,custodies)
        with self.assertRaisesRegex(ValueError,"across actual qualification"):
            D.source_observations(doc,candidate,meta,probe,{},E,helpers)
    def test_missing_source_file_even_with_coupled_map_digest_is_refused(self):
        doc,candidate,meta,probe,helpers,custodies=self.f.source_fixture()
        for c in custodies.values():
            c["physical"]["runtime"]["files"].pop("deploy/mac_default_hia_probe.py")
            c["complete_source_after_sha256"]=D.sha(D.canonical({"sources":c["sources"],"physical":c["physical"]}))
        self.f.refresh_source(doc,custodies)
        with self.assertRaises(ValueError):D.source_observations(doc,candidate,meta,probe,{},E,helpers)
    def test_source_observation_cannot_skip_original_load_candidate(self):
        doc,candidate,meta,probe,helpers,custodies=self.f.source_fixture()
        custodies["after"]["original_load_candidate_before_and_after"]=False
        self.f.refresh_source(doc,custodies)
        with self.assertRaises(ValueError):D.source_observations(doc,candidate,meta,probe,{},E,helpers)
    def test_interpreter_or_helper_physical_drift_across_execution_is_refused(self):
        for name in ("python","HEPTA_HIA_AGENT_JOURNAL_MANIFEST:image"):
            doc,candidate,meta,probe,helpers,custodies=self.f.source_fixture()
            custodies["after"]["inputs"][name]["ctime_ns"]+=1
            self.f.refresh_source(doc,custodies)
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,"across actual qualification"):
                D.source_observations(doc,candidate,meta,probe,{},E,helpers)
    def test_source_owner_phase_order_and_same_owner_reuse_refuse(self):
        doc,candidate,meta,probe,helpers,_=self.f.source_fixture()
        doc["ordered_sessions"][2]["started_monotonic_ns"]=3
        with self.assertRaises(ValueError):D.source_observations(doc,candidate,meta,probe,{},E,helpers)
    def test_default_source_observer_refuses_output_inside_installed_source(self):
        doc,_,_,_,_,custodies=self.f.source_fixture()
        binding=custodies["before"]["binding"]
        O.validate(binding)
        binding["output_directory"]=binding["hepta_root"]+"/evidence"
        with self.assertRaises(ValueError):O.validate(binding)
    def test_complete_source_custody_cannot_bind_another_profile_or_runtime(self):
        for field in ("host","runtime_root","candidate_sha256"):
            doc,candidate,meta,probe,helpers,custodies=self.f.source_fixture()
            custodies["after"]["binding"][field] = "foreign" if field=="host" else "/owned/foreign" if field=="runtime_root" else "0"*64
            self.f.refresh_source(doc,custodies)
            with self.subTest(field=field),self.assertRaises(ValueError):
                D.source_observations(doc,candidate,meta,probe,{},E,helpers)


class UnifiedProfileRoutes(unittest.TestCase):
    """Route-prefix controls only; empty source pairs cannot qualify a product."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="unified-profile-", dir=ROOT / "tests")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)
        self.fixture = Fixtures(self.root)

    def profiles(self, default):
        old, new = self.fixture.profiles()
        if not default:
            new = copy.deepcopy(old)
            new["hia_worker"].update({
                "working_directory": "/owned/current",
                "python_executable": "/owned/current-python",
                "worker_sha256": "d" * 64, "backend_sha256": "e" * 64,
                "catalog_sha256": "f" * 64,
                "complete_pipeline_source_profile": Q.PROFILE,
                "complete_pipeline_source_root": "/owned/current",
                "complete_pipeline_source_manifest": "/owned/current-manifest.json",
                "complete_pipeline_source_manifest_sha256": "1" * 64,
                "complete_pipeline_source_cold_report": "/owned/current-cold.json",
                "complete_pipeline_source_cold_report_sha256": "2" * 64})
        return old, new

    def route(self, default, schema, *, cross_host=False, extra=(), remove=(),
              source_qualified=True, worker_matches_commit=True):
        old, new = self.profiles(default)
        names = {"candidate", "probe_config", "preflight", "whole_contract",
                 "baseline_whole_contract", "native_build_review", "hia_catalog", "captures"}
        if default:
            names.add("default12")
        if cross_host:
            names.add("cross_host")
        names.update(extra)
        names.difference_update(remove)
        refs = {name: {"fixture_name": name} for name in names}
        candidate = {"schema": schema, "source_qualified": source_qualified,
                     "worker_matches_commit": worker_matches_commit, "source_pair": {}}
        request = {"hia_upgrade_profile": D.PROFILE if default else Q.PROFILE,
                   "qualification": refs}
        def captured_value(ref):
            return (candidate if ref["fixture_name"] == "candidate" else {}), {"sha256": "a" * 64}
        return old, new, request, captured_value

    def refuse_at(self, default, schema, reason, **options):
        old, new, request, reader = self.route(default, schema, **options)
        with patch.object(Q, "value", side_effect=reader) as read, \
             patch.object(Q, "reference", side_effect=AssertionError("unexpected external read")), \
             self.assertRaisesRegex(ValueError, reason):
            Q.qualify(request, encode(old), encode(new), {"sha256": "b" * 64})
        return read.call_count

    def test_three_explicit_routes_reach_the_independent_source_pair_boundary(self):
        for default, schema, cross in (
            (True, "hepta.hia.unified-candidate.v2", False),
            (False, "hepta.hia.unified-candidate.v3", False),
            (False, "hepta.hia.unified-candidate.v4", True)):
            with self.subTest(default=default, schema=schema):
                count = self.refuse_at(default, schema, "exact source commits required",
                                      cross_host=cross)
                self.assertEqual(count, 8 if default else 7)

    def test_candidate_versions_cannot_cross_profile_boundaries(self):
        for default, schema in (
            (True, "hepta.hia.unified-candidate.v3"),
            (True, "hepta.hia.unified-candidate.v4"),
            (False, "hepta.hia.unified-candidate.v2")):
            with self.subTest(default=default, schema=schema):
                self.refuse_at(default, schema, "source-qualified versioned candidate required")

    def test_default_route_rejects_cross_host_records_before_any_capture_read(self):
        count = self.refuse_at(True, "hepta.hia.unified-candidate.v2",
                               "qualification input set differs", cross_host=True)
        self.assertEqual(count, 0)

    def test_pipeline_route_cannot_acquire_default12_records(self):
        for schema, cross in (("hepta.hia.unified-candidate.v3", False),
                              ("hepta.hia.unified-candidate.v4", True)):
            with self.subTest(schema=schema):
                count = self.refuse_at(False, schema, "qualification input set differs",
                                       cross_host=cross, extra=("default12",))
                self.assertEqual(count, 0)

    def test_v4_requires_cross_host_and_v3_refuses_it(self):
        for schema, cross in (("hepta.hia.unified-candidate.v4", False),
                              ("hepta.hia.unified-candidate.v3", True)):
            with self.subTest(schema=schema):
                self.refuse_at(False, schema, "v4 requires explicit remote source evidence",
                               cross_host=cross)

    def test_unknown_profiles_refuse_before_configuration_or_reference_read(self):
        for selected in (None, False, 1, [], {}, "unregistered-profile"):
            with self.subTest(selected=selected), \
                 patch.object(Q, "profile_delta", side_effect=AssertionError("wrong pipeline route")), \
                 patch.object(D, "profile_delta", side_effect=AssertionError("wrong default route")), \
                 patch.object(Q, "value", side_effect=AssertionError("unexpected reference read")), \
                 self.assertRaisesRegex(ValueError, "unknown HIA upgrade qualification profile"):
                Q.qualify({"hia_upgrade_profile": selected}, b"", b"", {})

    def test_missing_or_non_string_candidate_schema_fails_closed(self):
        for schema in (None, False, 1, [], {}, "hepta.hia.unified-candidate.v5"):
            for default in (True, False):
                with self.subTest(schema=schema, default=default):
                    self.refuse_at(default, schema, "source-qualified versioned candidate required")

    def test_unqualified_candidate_cannot_reach_source_pair_validation(self):
        for flag in ("source_qualified", "worker_matches_commit"):
            for value in (False, None, 1):
                with self.subTest(flag=flag, value=value):
                    self.refuse_at(False, "hepta.hia.unified-candidate.v3",
                                   "source-qualified versioned candidate required", **{flag: value})

    def test_legacy_cross_host_and_default_owner_sources_remain_distinct(self):
        self.assertEqual(U.PINS["hia_worker_source_evidence"], Q.CROSS_HOST_EVIDENCE_SHA256)
        self.assertEqual(U.sha(Path(U.E.__file__).read_bytes()), Q.CROSS_HOST_EVIDENCE_SHA256)
        self.assertEqual(ORIGINALS["files"]["hia_worker_source_evidence.py"]["sha256"],
                         D.OWNER_EVIDENCE_SHA256)
        self.assertNotEqual(Q.CROSS_HOST_EVIDENCE_SHA256, D.OWNER_EVIDENCE_SHA256)
        self.assertNotEqual(U.E.TRANSPORT_SHA256, D.TRANSPORT_SHA256)

    def test_replacing_old_captured_owner_with_default_owner_refuses_before_entry(self):
        copied = self.root / "different-owner"
        copied.mkdir(mode=0o700)
        for name in U.identity():
            path = copied / name
            path.write_bytes((ROOT / "deploy" / name).read_bytes())
            path.chmod(0o644)
        raw = base64.b64decode(
            ORIGINALS["files"]["hia_worker_source_evidence.py"]["content_base64"], validate=True)
        (copied / "hia_worker_source_evidence.py").write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "helper source pin differs"):
            module(copied / "mac_runtime_upgrade.py")

if __name__=="__main__":
    unittest.main(verbosity=2)
