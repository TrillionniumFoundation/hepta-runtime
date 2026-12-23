"""Synthetic controls for declared live selection; never a live qualification."""
from __future__ import annotations
import argparse,copy,json,sys,tempfile,time,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
sys.dont_write_bytecode=True
HERE=Path(__file__).absolute().parent;sys.path.insert(0,str(HERE))
import declared_live_qualification as live
import declared_live_selection as selection
import declared_live_input_contract as contract
import prepare_declared_live_plan as preparation
import run_declared_live_read as outer
from test_declared_live_input_source import fixture_domain
from live_input_common import pin,digest,wire,write_new
p=live.p

def records(domain_path="/synthetic/independent-domain.json"):
    f={k:p.decode((live.CANONICAL/"fixtures"/(k+".json")).read_bytes())
       for k in ("subject","profile","ledger","entry","runtime-config")}
    f["config"]=f.pop("runtime-config");f["domain"]=fixture_domain();f["domain_raw"]=wire(f["domain"])
    f["selected"]={"path":domain_path,**pin(f["domain_raw"])}
    locator={k:f["selected"][k] for k in ("path","sha256")}
    subject,profile,ledger,entry=(f[k] for k in ("subject","profile","ledger","entry"))
    subject.update(profile=contract.PROFILE,selection_kind=contract.SELECTION,
        source=copy.deepcopy(f["domain"]["source"]),
        evidence_domain={"bytes":len(f["domain_raw"]),"sha256":digest(f["domain_raw"]),"declaration":f["domain"]})
    subject["identity"]["catalog_sha256"]=contract.CATALOG["sha256"]
    for name,value in subject["evidence"].items():
        value["schema"]=f["domain"]["evidence"][name]["schema"]
        value["producer"]=copy.deepcopy(f["domain"]["evidence"][name]["producer"])
    ledger.update(schema="hepta.hia.installed-release-ledger-helper-config.v3",evidence_domain=dict(locator))
    profile["identity"]=copy.deepcopy(subject["identity"])
    profile["selection"].update(profile=contract.PROFILE,evidence_domain=dict(locator))
    entry.update(profile=contract.PROFILE,identity=copy.deepcopy(subject["identity"]))
    f["config"]["hia_native_read"]=profile
    f["arguments"]={"catalog_sha256":contract.CATALOG["sha256"],"artifact":{"synthetic":True},"max_bytes":512}
    key="hia-agent-"+"f"*64;host=f["config"]["hosts"][profile["host"]]
    f["job"]={"id":"source-only-job","idempotency_key":key,"host":profile["host"],
        "remote_job_dir":host["remote_state_dir"]+"/jobs/source-only-job",
        "ssh_target":host["ssh_target"],"manager_scope":p.MANAGER_SCOPE}
    f["owner"]={"schema":p.OWNER_SCHEMA,"tool":"hia_read","transport_arguments":f["arguments"],
        "job_id":f["job"]["id"],"owner_key":key,"manager_scope":p.MANAGER_SCOPE,
        "terminal":{"selection":{"profile":p.PROFILE}},"capture":{},
        "prepared":{"profile":profile,"worker":{"schema":"hia-agent-worker-request-v1","tool":"hia_read",
            "arguments":f["arguments"],"catalog_sha256":contract.CATALOG["sha256"],"profile_sha256":"","request_sha256":""},
            "params":{"idempotency_key":key,"host":profile["host"],"executable":entry["argv"][0],
                "args":entry["argv"][1:],"stdin":"","timeout_seconds":20,"nice":0,
                "cpu_quota_percent":100,"memory_max_bytes":2<<30,
                "env":{"PATH":"","LANG":"C","LC_ALL":"C","TZ":"UTC"}}}}
    refresh(f);return f

def refresh(f):
    f["subject_raw"]=wire(f["subject"]);subject_sha=digest(f["subject_raw"])
    f["ledger"]["subject"]["sha256"]=subject_sha;f["ledger_raw"]=wire(f["ledger"])
    f["profile"]["selection"]["subject"]=copy.deepcopy(f["ledger"]["subject"])
    f["profile"]["selection"]["ledger"]["sha256"]=digest(f["ledger_raw"])
    f["entry"]["subject_sha256"]=subject_sha
    worker=f["owner"]["prepared"]["worker"];worker["profile_sha256"]=p.sha(p.wire(f["profile"]))
    worker["request_sha256"]=p.sha(p.wire({k:v for k,v in worker.items() if k!="request_sha256"}))
    f["owner"]["prepared"]["params"]["stdin"]=p.wire(worker,True).decode()
    f["owner"]["capture"]={"subject_json":f["subject_raw"].decode(),"subject_sha256":subject_sha,
        "profile_json":p.wire(f["profile"]).decode(),"entry_json":p.wire(f["entry"]).decode(),
        "domain_json":f["domain_raw"].decode()}

def check(f,selected=None):
    selected=selected or selection.DeclaredLiveSelection(f["domain_raw"],f["selected"])
    return selected.check_owner(p.wire(f["owner"]),f["job"],"hia_read",f["arguments"],f["config"],
        f["subject_raw"],f["profile"],f["entry"],f["ledger_raw"],p)

def staged(f):
    local={k:wire(f[k]) for k in ("subject","profile","ledger","entry")}
    config=copy.deepcopy(f["config"]);old=config.pop("hia_worker_terminal")
    prefixes=config["hosts"][f["profile"]["host"]]["allowed_read_path_prefixes"]
    oldroot=old["manifest"].rsplit("/",1)[0];prefixes.remove(oldroot)
    original=wire(config);policy="/synthetic/success"
    local["success_manifest"]=wire({"fixture_only":True})
    config["hia_worker_terminal"]={"profile":p.PROFILE,"manifest":policy+"/manifest.json",
                                  "manifest_sha256":digest(local["success_manifest"])}
    prefixes.append(policy);local["config"]=wire(config);local["evidence_domain"]=f["domain_raw"]
    local["artifacts"]=wire({"payloads":{"text":pin(live.original.TEXT),"binary":pin(live.original.BINARY)}})
    host=config["hosts"][f["profile"]["host"]]
    authority={"controller_state_dir":config["state_dir"],"execution_mode":host["execution_mode"],
        "host":f["profile"]["host"],"remote_state_dir":host["remote_state_dir"],
        "ssh_target":host["ssh_target"],"worker_state_root":f["profile"]["state_root"]}
    d={"schema":selection.STAGING_SCHEMA,"scope":selection.STAGING_SCOPE,"phase":"LOCAL_DATA_PREPARED",
        "evidence_domain":f["selected"],"business_source":f["domain"]["source"],"helper_core":contract.CORE,
        "component_evidence":f["subject"]["evidence"],"profile":p.PROFILE,"manager_scope":p.MANAGER_SCOPE,
        "limits":p.LIMITS,"journal_root":f["ledger"]["journal_root"],
        "authority_sha256":f["ledger"]["authority_sha256"],"authority":authority,
        "original_subject_profile_ledger_entry_unchanged":True,"source_before_after_equal":True,
        "original_inputs":{"selection/"+k+".json":pin(local[k]) for k in ("subject","profile","ledger","entry")},
        "outputs":{"runtime-config.json":pin(local["config"]),
                   "success-manifest.original.json":pin(local["success_manifest"])},
        "configuration_changes":["hia_worker_terminal","hosts."+f["profile"]["host"]+".allowed_read_path_prefixes:+"+policy]}
    d["original_inputs"]["selection/runtime-config.json"]=pin(original)
    for k in ("current_host_authority_observed","lease_acquired","lease_released","live_read_qualified",
        "live_release_qualified","manager_invoked","manager_success_qualified","remote_staging_written",
        "runtime_binary_selected","runtime_provider_invoked","rust_start_golden_verified","whole_worker_release_qualified"):
        d[k]=False
    local["staging"]=wire(d);return local,config

def plan_fixture(f,local=None):
    inputs={name:{"path":"/synthetic/inputs/"+name,**pin(raw),"maximum":16<<20}
            for name,raw in (local or {}).items()}
    inputs["release_inputs"]={"path":"/synthetic/release-inputs.json",**pin(b"{}"),"maximum":1<<20}
    inputs["evidence_domain"]={**f["selected"],"maximum":65536}
    return {"schema":selection.PLAN_SCHEMA,"scope":selection.SCOPE,"qualification_seconds":150,"cleanup_seconds":3,
        "runtime_binary":{"path":"/synthetic/runtime",**pin(b"ELF")},
        "runtime_source":{"root":"/synthetic/Runtime","tree":contract.RUNTIME["tree"],"files":1,"bytes":1},
        "business_core":dict(contract.CORE),
        "helper_core":{"root":"/synthetic/Core",**contract.CORE,"files":contract.CORE_FILES,"bytes":contract.CORE_BYTES},
        "evidence_domain":f["selected"],"local_inputs":inputs,
        "remote_inputs":[{"path":f["selected"]["path"],"maximum":65536,"retain":False,
            "expected":{k:f["selected"][k] for k in ("bytes","sha256")}}],
        "driver_sources":{name:{"path":str(path),**pin(path.read_bytes())} for name,path in live.driver_paths().items()},
        "runtime_gate":{"fixture_only":True},"source_controls_do_not_authorize_live":True,**p.FALSE_SCOPE}

class DeclaredLiveControls(unittest.TestCase):
    def test_complete_declared_owner_uses_original_protocol(self):
        f=records();self.assertEqual(check(f),f["owner"])
        with self.assertRaises(ValueError):
            p.check_owner(p.wire(f["owner"]),f["job"],"hia_read",f["arguments"],f["config"],
                          f["subject_raw"],f["profile"],f["entry"])

    def test_explicit_new_business_core_keeps_the_legacy_gate_closed(self):
        f=records();s=selection.DeclaredLiveSelection(f["domain_raw"],f["selected"])
        pair={"schema":"hepta.runtime.release-pair.v1","profile":"linux-x86_64-core-runtime.v1",
              "core":{"repository":"TrillionniumFoundation/Hepta",**contract.CORE}}
        self.assertEqual(s.check_business_pair(wire(pair),p),contract.CORE)
        with self.assertRaises(ValueError):p.check_business_pair(wire(pair))
        pair["core"]["tree"]="1"*40
        with self.assertRaises(ValueError):s.check_business_pair(wire(pair),p)

    def test_owner_capture_missing_changed_or_extra_domain_refuses(self):
        for change in ("missing","changed","extra"):
            f=records();c=f["owner"]["capture"]
            if change=="missing":del c["domain_json"]
            elif change=="changed":c["domain_json"]+="\n"
            else:c["ambient_declaration"]=f["domain_raw"].decode()
            with self.subTest(change=change),self.assertRaises(ValueError):check(f)

    def test_subject_cannot_rebind_the_independent_declaration(self):
        f=records();original=selection.DeclaredLiveSelection(f["domain_raw"],f["selected"])
        f["subject"]["evidence_domain"]["declaration"]["source"]["source_profiles"]["artifact"]["tree"]="2"*40
        refresh(f)
        with self.assertRaises(ValueError):check(f,original)
        raw=wire(f["subject"]["evidence_domain"]["declaration"])
        with self.assertRaises(ValueError):selection.DeclaredLiveSelection(raw,f["selected"])

    def test_rebound_profile_and_journal_domain_locator_refuse(self):
        f=records()
        for row in (f["ledger"]["evidence_domain"],f["profile"]["selection"]["evidence_domain"]):
            row["path"]="/synthetic/rebound.json"
        refresh(f)
        with self.assertRaises(ValueError):check(f)

    def test_mixed_core_catalog_and_component_producer_refuse(self):
        for change in ("core","catalog","producer","report-schema"):
            f=records()
            if change=="core":f["subject"]["source"]["core"]["tree"]="3"*40
            elif change=="catalog":f["subject"]["source"]["catalog"]["sha256"]="3"*64
            elif change=="producer":f["subject"]["evidence"]["capsule"]["producer"]={"commit":"3"*40,"tree":"4"*40}
            else:f["subject"]["evidence"]["capsule"]["schema"]="legacy.v1"
            refresh(f)
            with self.subTest(change=change),self.assertRaises(ValueError):check(f)

    def test_legacy_or_partial_journal_refuses(self):
        for change in ("legacy","missing-domain","missing-module"):
            f=records()
            if change=="legacy":f["ledger"]["schema"]="hepta.hia.installed-release-ledger-helper-config.v2"
            elif change=="missing-domain":del f["ledger"]["evidence_domain"]
            else:f["ledger"]["modules"].pop(next(iter(f["ledger"]["modules"])))
            refresh(f)
            with self.subTest(change=change),self.assertRaises(ValueError):check(f)

    def test_original_resources_environment_and_entry_binding_are_unchanged(self):
        for key,value in (("timeout_seconds",21),("nice",1),("cpu_quota_percent",101),
                          ("memory_max_bytes",3<<30),("env",{"PATH":"/usr/bin"})):
            f=records();f["owner"]["prepared"]["params"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):check(f)
        for key,value in (("profile","legacy"),("subject_sha256","5"*64),("identity",{"catalog_sha256":"5"*64})):
            f=records();f["entry"][key]=value;f["owner"]["capture"]["entry_json"]=p.wire(f["entry"]).decode()
            with self.subTest(key=key),self.assertRaises(ValueError):check(f)

    def test_staging_inverts_to_original_complete_configuration(self):
        f=records();local,config=staged(f);s=selection.DeclaredLiveSelection(f["domain_raw"],f["selected"])
        self.assertEqual(s.check_staging(local,config,f["profile"],f["ledger_raw"],p)["scope"],selection.STAGING_SCOPE)
        config["hosts"][f["profile"]["host"]]["allowed_write_path_prefixes"].append("/synthetic/extra")
        local["config"]=wire(config);d=p.decode(local["staging"])
        d["outputs"]["runtime-config.json"]=pin(local["config"]);local["staging"]=wire(d)
        with self.assertRaises(ValueError):s.check_staging(local,config,f["profile"],f["ledger_raw"],p)

    def test_staging_mixed_scope_and_source_only_live_claims_refuse(self):
        for key,value in (("scope",p.STAGING_SCOPE),("schema","legacy.v1"),("helper_core",p.HELPER_CORE),
                          ("lease_acquired",True),("live_read_qualified",True),("source_before_after_equal",False)):
            f=records();local,config=staged(f);d=p.decode(local["staging"]);d[key]=value;local["staging"]=wire(d)
            with self.subTest(key=key),self.assertRaises(ValueError):
                selection.DeclaredLiveSelection(f["domain_raw"],f["selected"]).check_staging(
                    local,config,f["profile"],f["ledger_raw"],p)

    def test_closed_plan_has_no_legacy_dev_or_ambient_fallback(self):
        plan=plan_fixture(records());live.validate_plan(plan)
        for change in ("schema","scope","business","domain","dev","unknown"):
            bad=copy.deepcopy(plan)
            if change=="schema":bad["schema"]="hepta.native-read.current-live-plan.v1"
            elif change=="scope":bad["scope"]=p.SCOPE
            elif change=="business":bad["business_core"]=p.BUSINESS_SOURCE["core"]
            elif change=="domain":del bad["evidence_domain"]
            elif change=="dev":del bad["local_inputs"]["release_inputs"]
            else:bad["ambient_context"]=True
            with self.subTest(change=change),self.assertRaises(ValueError):live.validate_plan(bad)

    def test_full_driver_closure_and_original_budget_are_required(self):
        plan=plan_fixture(records())
        for key,value in (("qualification_seconds",151),("qualification_seconds",True),("cleanup_seconds",4)):
            bad=copy.deepcopy(plan);bad[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):live.validate_plan(bad)
        for name in live.driver_paths():
            bad=copy.deepcopy(plan);del bad["driver_sources"][name]
            with self.subTest(name=name),self.assertRaises(ValueError):live.validate_plan(bad)

    def test_actual_source_capture_admits_data_without_executing_runtime(self):
        with tempfile.TemporaryDirectory(prefix="declared-live-data-") as name:
            root=Path(name);f=records(str(root/"domain.json"));local,config=staged(f)
            plan=plan_fixture(f,local);local["release_inputs"]=b"{}"
            for key,raw in local.items():
                path=root/("input-"+key+".json")
                if key=="evidence_domain":path=root/"domain.json"
                path.write_bytes(raw);plan["local_inputs"][key]={"path":str(path),**pin(raw),
                    "maximum":65536 if key=="evidence_domain" else 16<<20}
            folder=root/"capture";folder.mkdir()
            with mock.patch.object(live.original.transport,"Session",side_effect=AssertionError("no Runtime")):
                q=live.DeclaredQualification(plan,folder,time.monotonic()+5)
                self.assertEqual(q.selected.raw,f["domain_raw"])
                self.assertEqual(q.check_owner(p.wire(f["owner"]),f["job"],"hia_read",f["arguments"]),f["owner"])

    def test_business_cleanup_and_recovery_use_the_same_canonical_methods(self):
        for name in ("one_call","capture_call","replay","final_source_check","remote_sources","installed"):
            self.assertIs(getattr(live.DeclaredQualification,name),getattr(live.original.Qualification,name))

    def test_plan_preparation_captures_the_independent_domain(self):
        f=records();args=SimpleNamespace(core_root="/synthetic/Core",core_rows="/synthetic/rows.json",
            evidence_domain=f["selected"]["path"],evidence_domain_local="/synthetic/local-declaration.json",
            evidence_domain_bytes=f["selected"]["bytes"],
            evidence_domain_sha256=f["selected"]["sha256"],release_inputs="/synthetic/release.json",jobctl="/synthetic/jobctl")
        context=preparation.Preparation(args);self.assertEqual(context.evidence_domain,f["selected"])
        self.assertEqual(context.core["commit"],contract.CORE["commit"])
        self.assertEqual(context.local["evidence_domain"],"/synthetic/local-declaration.json")
        args.evidence_domain_sha256="invalid"
        with self.assertRaises(ValueError):preparation.Preparation(args)

    def test_outer_owner_selects_the_original_protocol_and_exact_driver(self):
        raw=wire(plan_fixture(records()));args=SimpleNamespace(plan="/synthetic/plan.json",
            plan_bytes=len(raw),plan_sha256=digest(raw),output="/synthetic/output")
        with mock.patch.object(live.original,"read_pinned",return_value=raw), \
             mock.patch.object(outer.original,"run_selected",return_value={"fixture_only":True}) as call:
            self.assertEqual(outer.run(args),{"fixture_only":True})
        values=call.call_args.args
        self.assertEqual(values[2],HERE/"declared_live_qualification.py")
        self.assertEqual(values[3],selection.SCOPE)
        self.assertEqual(values[5],"hepta.native-read-declared-live-qualification.v1")
        self.assertIs(values[6],live.validate_plan)

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument("--output",required=True)
    args=parser.parse_args();started=time.monotonic()
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(DeclaredLiveControls)
    result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2).run(suite)
    report={"schema":"hepta.declared-live.source-controls.v1","passed":result.wasSuccessful(),
        "tests":result.testsRun,"skipped":len(result.skipped),"failures":len(result.failures),
        "errors":len(result.errors),"elapsed_seconds":time.monotonic()-started,
        "synthetic_data_only":True,"runtime_binary_executed":False,"native_worker_executed":False,
        "manager_invoked":False,"journal_initialized":False,"lease_acquired":False,"live_qualified":False}
    write_new(Path(args.output),wire(report));print(wire(report).decode(),end="")
    raise SystemExit(0 if report["passed"] and not result.skipped else 1)

if __name__=="__main__":main()
