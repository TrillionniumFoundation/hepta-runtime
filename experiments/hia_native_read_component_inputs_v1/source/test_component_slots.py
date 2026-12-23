"""Inert fixture controls. No report here is native execution evidence."""
from __future__ import annotations
import ast
import copy
import json
from pathlib import Path
import sys
import types
import unittest

HERE=Path(__file__).absolute().parent
REFERENCE=HERE.parent/"reference"
model=types.ModuleType("slot_model_controls"); model.__file__=str(HERE/"component_slot_model.py")
exec(compile(Path(model.__file__).read_bytes(),model.__file__,"exec",dont_inherit=True),model.__dict__)

def original_function(file,name,namespace):
    path=REFERENCE/file
    module=ast.parse(path.read_bytes(),filename=str(path))
    chosen=[n for n in module.body if isinstance(n,ast.FunctionDef) and n.name==name]
    if len(chosen)!=1: raise AssertionError("original complete function absent")
    exec(compile(ast.Module(body=chosen,type_ignores=[]),str(path),"exec",dont_inherit=True),namespace)
    return namespace[name]

def template(name):
    return json.loads((REFERENCE/("hia_native_worker_read_82624_v1__"+name)).read_bytes())

def header(current,schema,profile):
    return {"schema":schema,"profile":profile,"core":current["core"],"catalog":current["catalog"],
            "complete_core_snapshot":current["core_snapshot"],"complete_core_source_files":current["core_files"],
            "passed":True,"phase":"completed","source_after":True,"cleanup_errors":[],
            **{k:False for k in model.FALSE_FIELDS}}

def native_fixture(current,family):
    count,schema,profile=model.NATIVE[family]
    value=header(current,schema,profile)
    value.update(mappings_closed=True,retained_B3=current["retained_B3"],fresh_cold_campaign=None,
                 native_calls=[{"case":"inert-"+str(i)} for i in range(count)])
    value["native_compile_calls" if family=="collection" else "native_compile_or_pack_calls"]=count
    return value

def put(value,path,selected):
    for key in path[:-1]: value=value.setdefault(key,{})
    value[path[-1]]=selected

class SlotControls(unittest.TestCase):
    def setUp(self):
        self.ti=template("CURRENT_INVENTORY_INPUTS.json")
        self.tr=template("READ_SET_INPUTS.json")
        self.tc=template("CAPSULE_SOURCE_PINS.json")
        self.current={"core":{"commit":"1"*40,"tree":"2"*40},"producer":{"commit":"3"*40,"tree":"4"*40},
                      "core_snapshot":model.pin(b"inert complete source rows"),"catalog":model.pin(b"inert catalog"),
                      "retained_B3":model.pin(b"inert compiler, never executed"),"core_files":4765}
        self.reports={n:native_fixture(self.current,n) for n in model.FAMILIES}
        self.files={n:("inert member "+n).encode() for n in self.ti["physical_files"]}
        for n,row in self.ti["physical_files"].items():
            pin=model.pin(self.files[n]); selected=pin["sha256"] if row["kind"]=="Store-module" else pin
            put(self.reports[row["component"]],row["report_selector"],selected)
        self.cost=b"inert cost image"
        self.reports["store"]["native_calls"][0]={"case":self.ti["cost_flat"]["report_case"],"image":model.pin(self.cost)}
        self.raws={n:model.wire(v) for n,v in self.reports.items()}
        self.i=model.inventory_inputs(self.ti,self.current,self.raws,self.files,self.cost)
        self.iraw=model.wire(self.i); self.invraw=model.wire(model.expected_inventory(self.i))
        inv=header(self.current,"hepta.hia.current-native-read-inventory-staging.v1",model.INVENTORY_PROFILE)
        inv.update(source_manifest=model.pin(self.iraw),components=self.i["components"],inventory=model.pin(self.invraw),
                   native_target_entries=0,component_inputs_after=True,copied_outputs_after=True)
        self.platform=b"inert platform"; self.authority=b"inert authority"
        self.launcher=b"H"*176+self.platform+self.authority
        launcher=native_fixture(self.current,"launcher")
        launcher.update(executable=model.pin(self.launcher),full_elf_and_compiled_authority_checked=True,
                        capsule_issued=False,complete_role_set_loaded=False)
        collection=native_fixture(self.current,"collection")
        self.tools={n:("inert tool "+n).encode() for n in self.tr["collection_products"]}
        collection["products"]={n:{**model.pin(raw),"complete_elf_comparison":True} for n,raw in self.tools.items()}
        self.rr={"inventory":model.wire(inv),"launcher":model.wire(launcher),"collection":model.wire(collection)}
        self.outer={"after_ECHILD":True,"cleanup_seconds":3,"job_id":"inert-not-a-process",
                    "report":model.pin(b"inert outer, never evidence"),"status":"succeeded","wall_seconds":150}
        self.r=model.read_set_inputs(self.tr,self.current,self.iraw,self.rr,self.invraw,self.launcher,self.tools,self.outer)
        self.rraw=model.wire(self.r)
        self.retained=json.loads((REFERENCE/"hia_native_worker_read_recovery_v1__CAPSULE_SOURCE_PINS.json").read_bytes())
        self.retained["authority_image"]=model.pin(self.authority)
        self.retained["launcher_platform"]=model.pin(self.platform)
        self.tc["authority_image"]=model.pin(self.authority)
        self.tc["launcher_platform"]=model.pin(self.platform)
        self.tc["retained_capsule_manifest"]=model.pin(model.wire(self.retained))
        self.installed={**self.files,"hia-agent-read-launcher":self.launcher}
        self.collection=b"inert collection, never installed"
        install=header(self.current,model.INSTALL_SCHEMA,model.INSTALL_PROFILE)
        install.update(source_manifest=model.pin(self.rraw),collection=model.pin(self.collection),completed_native_operations=4,
                       native_target_entries=4,native_calls=[{"passed":True} for _ in range(4)],
                       installed_collection_byte_exact=True,original_inputs_after=True,copied_outputs_after=True,installed_outputs_after=True)
        self.installraw=model.wire(install)

    def capsule(self,**changes):
        args={"template":self.tc,"retained":self.retained,"current":self.current,"inventory_raw":self.iraw,
              "read_set_raw":self.rraw,"installation_raw":self.installraw,"collection":self.collection,
              "installed":self.installed,"authority":self.authority,"platform":self.platform}
        args.update(changes); return model.capsule_inputs(**args)

    def consumer_namespace(self,profile,manifest_pin,**extra):
        def relative(name):
            model.require(type(name) is str and name and not name.startswith("/")
                          and all(p not in ("",".","..") for p in name.split("/")),"unsafe fixture selector")
            return name.split("/")
        ns={"__builtins__":__builtins__,"Path":Path,"json":json,"PROFILE":profile,"MANIFEST_PIN":manifest_pin,
            "current":types.SimpleNamespace(CORE=self.current["core"],CATALOG=self.current["catalog"]),
            "FALSE_BOUNDARIES":model.FALSE_FIELDS,"require":model.require,"canonical":model.wire,
            "COMPONENTS":model.FAMILIES,"MAX_FILE":8<<20,
            "HERE":Path("/inert"),"_package_context":types.SimpleNamespace(package_input=lambda _h,n:n),
            "admission":types.SimpleNamespace(pin=model.pin,unique_object=model.unique,relative_parts=relative)}
        ns.update(extra); return ns

    def test_original_inventory_consumer_and_exact_record(self):
        ns=self.consumer_namespace(model.INVENTORY_PROFILE,model.pin(self.iraw))
        ns["admission"].read_regular=lambda _p:self.iraw
        load=original_function("current_inventory.py","load_inputs",ns)
        self.assertEqual(load(),(self.i,self.iraw))
        record=original_function("current_inventory.py","inventory_record",ns)
        self.assertEqual(model.wire(record(self.i)),self.invraw)
        self.assertEqual(len(self.i["physical_files"]),26)
        self.assertEqual(len(self.i["role_names"]),19)

    def test_original_read_set_consumer_and_historical_failure_preserved(self):
        ns=self.consumer_namespace(model.INSTALL_PROFILE,model.pin(self.rraw),SCHEMA=model.INSTALL_SCHEMA,CAPACITY=32<<20,
            inventory=types.SimpleNamespace(load_inputs=lambda:(self.i,self.iraw),MANIFEST_PIN=model.pin(self.iraw)))
        ns["admission"].read_regular=lambda _p:self.rraw
        self.assertEqual(original_function("install_current_read_set.py","load_inputs",ns)(),(self.r,self.rraw))
        self.assertEqual(self.r["collection_original_outer_observer"],self.tr["collection_original_outer_observer"])
        self.assertNotEqual(self.r["collection_current_outer_observer"],self.tr["collection_current_outer_observer"])

    def test_original_capsule_consumer_and_all_current_producers(self):
        capsule=self.capsule(); raw=model.wire(capsule); retained_raw=model.wire(self.retained)
        files={"CAPSULE_SOURCE_PINS.json":raw,"CURRENT_INVENTORY_INPUTS.json":self.iraw,"READ_SET_INPUTS.json":self.rraw,
               "/retained/CAPSULE_SOURCE_PINS.json":retained_raw}
        ns=self.consumer_namespace(model.CAPSULE_PROFILE,model.pin(raw),
            CATALOG="docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",ROLE_NAMES=tuple(self.i["role_names"]),
            DOMAINS=self.retained["identity_domains"],ORIGINAL_MANIFEST_PIN=model.pin(retained_raw),
            launcher=types.SimpleNamespace(RETAINED=Path("/retained"),PLATFORM=self.retained["launcher_platform"]),
            read=lambda path:files[str(path)])
        self.assertEqual(original_function("build_current_capsule.py","load_inputs",ns)(),(capsule,raw))
        self.assertEqual({tuple(v["producer"].items()) for v in capsule["components"].values()},
                         {tuple(self.current["producer"].items())})
        self.assertEqual(len(capsule["physical_files"]),27)

    def test_inventory_rejects_missing_extra_and_mutated_physical_files(self):
        for mutation in ("missing","extra","changed"):
            files=dict(self.files); first=next(iter(files))
            if mutation=="missing": del files[first]
            elif mutation=="extra": files["unexpected-member"]=b"extra"
            else: files[first]+=b"changed"
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                model.inventory_inputs(self.ti,self.current,self.raws,files,self.cost)

    def test_inventory_rejects_wrong_source_failed_or_promoted_reports(self):
        for key,value in (("core",{"commit":"9"*40,"tree":"8"*40}),("catalog",model.pin(b"other")),
                          ("complete_core_snapshot",model.pin(b"other rows")),("passed",False),
                          ("whole_worker_release_qualified",True),("native_compile_or_pack_calls",17)):
            reports=dict(self.raws); bad=copy.deepcopy(self.reports["request"]); bad[key]=value
            reports["request"]=model.wire(bad)
            with self.subTest(key=key),self.assertRaises(ValueError):
                model.inventory_inputs(self.ti,self.current,reports,self.files,self.cost)

    def test_inventory_rejects_selector_swap_and_duplicate_cost_case(self):
        reports=copy.deepcopy(self.reports)
        names=list(reports["business"]["native_executables"])
        a,b=names[:2]
        reports["business"]["native_executables"][a],reports["business"]["native_executables"][b]=(
            reports["business"]["native_executables"][b],reports["business"]["native_executables"][a])
        with self.assertRaisesRegex(ValueError,"selector"):
            model.inventory_inputs(self.ti,self.current,{n:model.wire(v) for n,v in reports.items()},self.files,self.cost)
        reports=copy.deepcopy(self.reports)
        reports["store"]["native_calls"][1]=copy.deepcopy(reports["store"]["native_calls"][0])
        with self.assertRaisesRegex(ValueError,"unique original Store"):
            model.inventory_inputs(self.ti,self.current,{n:model.wire(v) for n,v in reports.items()},self.files,self.cost)
        with self.assertRaisesRegex(ValueError,"unique original Store"):
            model.inventory_inputs(self.ti,self.current,self.raws,self.files,self.cost+b"other")

    def test_read_set_rejects_rebound_inventory_and_missing_collection(self):
        bad=json.loads(self.invraw); bad["role_names"]=list(reversed(bad["role_names"]))
        raw=model.wire(bad); reports=dict(self.rr); r=json.loads(reports["inventory"])
        r["inventory"]=model.pin(raw); reports["inventory"]=model.wire(r)
        with self.assertRaisesRegex(ValueError,"projection"):
            model.read_set_inputs(self.tr,self.current,self.iraw,reports,raw,self.launcher,self.tools,self.outer)
        tools=dict(self.tools); tools.pop(next(iter(tools)))
        with self.assertRaisesRegex(ValueError,"four original"):
            model.read_set_inputs(self.tr,self.current,self.iraw,self.rr,self.invraw,self.launcher,tools,self.outer)

    def test_read_set_rejects_changed_owner_budget_and_product_bytes(self):
        for key,value in (("wall_seconds",151),("cleanup_seconds",4),("after_ECHILD",False),("status","failed")):
            outer={**self.outer,key:value}
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"150/3"):
                model.read_set_inputs(self.tr,self.current,self.iraw,self.rr,self.invraw,self.launcher,self.tools,outer)
        tools=dict(self.tools); tools[next(iter(tools))]+=b"changed"
        with self.assertRaisesRegex(ValueError,"collection product"):
            model.read_set_inputs(self.tr,self.current,self.iraw,self.rr,self.invraw,self.launcher,tools,self.outer)

    def test_capsule_rejects_changed_installed_closure_authority_and_abi(self):
        for action in ("missing","extra","changed"):
            files=dict(self.installed); key=next(iter(files))
            if action=="missing": del files[key]
            elif action=="extra": files["extra"]=b"not selected"
            else: files[key]+=b"other"
            with self.subTest(action=action),self.assertRaises(ValueError): self.capsule(installed=files)
        with self.assertRaisesRegex(ValueError,"authority or ABI"): self.capsule(authority=self.authority+b"other")
        with self.assertRaisesRegex(ValueError,"authority or ABI"): self.capsule(platform=self.platform+b"other")

    def test_capsule_rejects_incomplete_installation_and_old_launcher_producer(self):
        for key,value in (("completed_native_operations",3),("native_target_entries",3),
                          ("installed_outputs_after",False),("original_inputs_after",False),
                          ("installed_collection_byte_exact",False)):
            build=json.loads(self.installraw); build[key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"four actual"):
                self.capsule(installation_raw=model.wire(build))
        read_set=json.loads(self.rraw); read_set["components"]["launcher"]["commit"]="7"*40
        raw=model.wire(read_set); build=json.loads(self.installraw); build["source_manifest"]=model.pin(raw)
        with self.assertRaisesRegex(ValueError,"launcher producer"):
            self.capsule(read_set_raw=raw,installation_raw=model.wire(build))

    def test_canonical_data_refuses_duplicate_keys_nonfinite_and_trailing_reencoding(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1}',model.wire({"x":1})+b" "):
            with self.subTest(raw=raw),self.assertRaises(ValueError): model.decode(raw)

    def test_projection_never_sets_any_qualification_flag(self):
        for value in (self.i,self.r,self.capsule()):
            self.assertTrue(all(value[name] is False for name in model.FALSE_FIELDS))
        self.assertEqual(self.i["role_names"],self.ti["role_names"])
        for name,row in self.i["physical_files"].items():
            self.assertEqual({k:row[k] for k in ("component","kind","mode","relative_path","report_selector")},
                             {k:self.ti["physical_files"][name][k] for k in ("component","kind","mode","relative_path","report_selector")})

if __name__=="__main__": unittest.main()
