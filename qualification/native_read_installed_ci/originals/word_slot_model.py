"""Pure projections for the five original word-stage input slots.

The caller admits complete source domains and original producer evidence first.
These projections never execute a producer and never grant release authority.
"""
from __future__ import annotations
import base64
import copy
import hashlib
import json
import zlib

FALSE_FIELDS = (
    "whole_worker_release_qualified", "ordinary_mcp_worker_qualified",
    "subject_publication_authorized", "cold_qualified", "installed_worker_qualified",
    "release_or_recovery_qualified", "final_release_pair_qualified",
)
CURRENT_FIELDS = ("core", "core_snapshot", "catalog", "retained_B3")
WORD_LAUNCHER = ("hepta.hia.declared-word-io-launcher-development.v1",
                 "declared-retained-read-word-io-development-v1")
WORD_SET = ("hepta.hia.declared-word-read-set-install-development.v1",
            "declared-native-word-read-set-install-development-v1")
WORD_CAPSULE = ("hepta.hia.declared-native-word-read-capsule.v1",
                "declared-native-word-read-capsule-development-v1")
WORD_WORKER = ("hepta.hia.declared-word-read-worker-development.v1",
               "declared-native-word-read-worker-development-v1")
HISTORICAL_FILES = ("store-reopen-artifacts.stdout.bin", "trace-r2.child-limits.json",
                    "trace-r2.file-limit-failure.txt")

def require(condition, message):
    if not condition: raise ValueError(message)

def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()

def pin(raw):
    require(type(raw) is bytes, "complete original bytes required")
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest()}

def unique(pairs):
    value={}
    for name,item in pairs:
        require(name not in value, "duplicate key")
        value[name]=item
    return value

def decode(raw):
    value=json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite input")))
    require(type(value) is dict and wire(value)==raw, "canonical original object required")
    return value

def source_selection(current):
    require(type(current) is dict and set(current)=={*CURRENT_FIELDS,"producer","core_files"},
            "independent complete source selection required")
    for name in ("core","producer"):
        value=current[name]
        require(type(value) is dict and set(value)=={"commit","tree"}
                and all(type(x) is str and len(x)==40 and all(c in "0123456789abcdef" for c in x)
                        for x in value.values()), "independent Git identities required")
    require(type(current["core_files"]) is int and current["core_files"]>0,
            "complete official Core count required")

def current_manifest(value,current):
    source_selection(current)
    require(all(value.get(k)==current[k] for k in CURRENT_FIELDS)
            and all(value.get(k) is False for k in FALSE_FIELDS)
            and type(value.get("role_names")) is list
            and len(value["role_names"])==len(set(value["role_names"]))==19,
            "current source/role/authority relation differs")

def header(report,current,identity,*,phase=True):
    source_selection(current)
    require(report.get("schema")==identity[0] and report.get("profile")==identity[1]
            and report.get("passed") is True and report.get("source_after") is True
            and (not phase or report.get("phase")=="completed")
            and report.get("cleanup_errors")==[] and report.get("core")==current["core"]
            and report.get("catalog")==current["catalog"]
            and type(report.get("complete_core_source_files")) is int
            and report["complete_core_source_files"]==current["core_files"]
            and report.get("complete_core_snapshot")==current["core_snapshot"]
            and all(report.get(k) is False for k in FALSE_FIELDS),
            "original complete same-source producer required")

def encoded(raw):
    require(type(raw) is bytes and 0<len(raw)<=1<<20, "bounded full original fixture required")
    return {**pin(raw),"encoding":"base64-zlib",
            "data":base64.b64encode(zlib.compress(raw)).decode("ascii")}

def component(raw,current,identity):
    return {**copy.deepcopy(current["producer"]),"schema":identity[0],"profile":identity[1],"report":pin(raw)}

def word_set_inputs(template,current,read_set_raw,launcher_raw,launcher_image,source_contract):
    prior=decode(read_set_raw); report=decode(launcher_raw)
    current_manifest(prior,current); header(report,current,WORD_LAUNCHER)
    require(prior.get("schema")=="hepta.hia.current-native-read-set-install-development.v1.inputs"
            and prior.get("profile")=="declared-native-read-set-install-development-v1"
            and prior.get("budgets")=={"wall_seconds":20,"cleanup_seconds":3,"CPU_seconds":10,
                "address_bytes":2<<30,"output_bytes":32<<20}
            and all(type(v) is int for v in prior["budgets"].values()),
            "original baseline set domain required")
    require(set(prior.get("components",{}))=={"inventory","launcher","collection"}
            and all({k:c.get(k) for k in ("commit","tree")}==current["producer"]
                    for c in prior["components"].values()), "mixed baseline producer refused")
    require(type(source_contract) is dict
            and source_contract.get("schema")=="hepta.hia.declared-word-launcher-install-contract.v1"
            and source_contract.get("producer_schema")==WORD_LAUNCHER[0]
            and source_contract.get("producer_profile")==WORD_LAUNCHER[1]
            and source_contract.get("native_compile_or_pack_calls")==4
            and source_contract.get("original_authority_controls")==31
            and source_contract.get("candidate_authority_controls")==31
            and source_contract.get("digest_controls")==25
            and source_contract.get("role_names")==prior["role_names"]
            and report.get("source_relation")==source_contract.get("source_relation")
            and report.get("platform")==source_contract.get("platform")
            and report.get("retained_B3")==current["retained_B3"]
            and type(report.get("native_compile_or_pack_calls")) is int
            and report.get("native_compile_or_pack_calls")==4
            and len(report.get("native_calls",[]))==len(report.get("native_stage_attempts",[]))==4
            and report.get("full_elf_and_compiled_authority_checked") is True,
            "actual four-stage word source contract differs")
    require(pin(launcher_image)=={k:report.get("executable",{}).get(k) for k in ("bytes","sha256")},
            "complete actual word launcher differs")
    value=copy.deepcopy(prior)
    value.update(schema=WORD_SET[0]+".inputs",profile=WORD_SET[1],
        launcher_authority=copy.deepcopy(report["authority"]),
        launcher_digest_control=copy.deepcopy(report["digest_control"]),
        launcher_source_contract=copy.deepcopy(source_contract))
    value["components"]["launcher"]=component(launcher_raw,current,WORD_LAUNCHER)
    require(len(prior["physical_files"])==27 and "hia-agent-read-launcher" in prior["physical_files"],
            "original complete baseline 27-member set required")
    value["physical_files"]["hia-agent-read-launcher"]={**pin(launcher_image),"mode":"0500","kind":"ELF"}
    require(set(value)==set(template), "original word set field inventory differs")
    fixture={"schema":"hepta.hia.declared-word-launcher-install-originals.v1",
        "producer":current["producer"]["commit"],"tree":current["producer"]["tree"],
        "original_files":{"BUILD.json":encoded(launcher_raw),"hia-agent-read-launcher":encoded(launcher_image)}}
    return value,fixture

def word_capsule_inputs(template,current,baseline_raw,inventory_raw,word_set_raw,
                        fixture_raw,install_raw,collection,physical_raw,files):
    baseline=decode(baseline_raw); inventory=decode(inventory_raw)
    installed=decode(word_set_raw); fixture=decode(fixture_raw); report=decode(install_raw)
    for value in (baseline,inventory,installed): current_manifest(value,current)
    header(report,current,WORD_SET)
    require(baseline.get("schema")=="hepta.hia.declared-native-read-capsule-inputs.v1"
            and installed.get("schema")==WORD_SET[0]+".inputs"
            and installed.get("profile")==WORD_SET[1]
            and report.get("source_manifest")==pin(word_set_raw)
            and report.get("components")==installed.get("components")
            and report.get("budgets")==installed.get("budgets")
            and report.get("role_names")==installed.get("role_names")
            and report.get("physical_files")==27 and report.get("native_target_entries")==4
            and report.get("completed_native_operations")==4
            and len(report.get("native_calls",[]))==4
            and all(report.get(k) is True for k in ("original_inputs_after","copied_outputs_after",
                    "installed_outputs_after","installed_collection_byte_exact")),
            "complete original four-operation word installation required")
    require(set(files)==set(installed["physical_files"])==set(baseline["physical_files"])
            and len(files)==27 and len(inventory["physical_files"])==26
            and set(inventory["physical_files"])==set(files)-{"hia-agent-read-launcher"},
            "complete original installed membership required")
    for name,raw in files.items():
        require(pin(raw)=={k:installed["physical_files"][name][k] for k in ("bytes","sha256")},
                "installed original byte differs")
        if name!="hia-agent-read-launcher":
            require({k:inventory["physical_files"][name][k] for k in ("bytes","sha256","mode","kind","component")}
                    ==baseline["physical_files"][name]
                    and {k:baseline["physical_files"][name][k] for k in ("bytes","sha256","mode","kind")}
                    ==installed["physical_files"][name], "baseline member changed")
    physical=decode(physical_raw)
    require(pin(collection)==report.get("collection") and pin(physical_raw)==report.get("physical_manifest")
            and physical.get("schema")==WORD_SET[0]+".physical-manifest"
            and physical.get("profile")==WORD_SET[1] and physical.get("core")==current["core"]
            and physical.get("catalog")==current["catalog"]
            and physical.get("source_manifest")==pin(word_set_raw)
            and physical.get("collection")==pin(collection) and physical.get("files")==installed["physical_files"]
            and physical.get("physical_files")==27 and physical.get("role_names")==installed["role_names"]
            and physical.get("launcher_included") is True and physical.get("capsule_included") is False
            and all(physical.get(k) is False for k in FALSE_FIELDS), "original installed physical manifest differs")
    launcher=installed["components"]["launcher"]
    require({k:launcher.get(k) for k in ("commit","tree")}==current["producer"]
            and launcher.get("schema")==WORD_LAUNCHER[0] and launcher.get("profile")==WORD_LAUNCHER[1]
            and fixture.get("schema")=="hepta.hia.declared-word-launcher-install-originals.v1"
            and fixture.get("producer")==current["producer"]["commit"]
            and fixture.get("tree")==current["producer"]["tree"]
            and set(fixture.get("original_files",{}))=={"BUILD.json","hia-agent-read-launcher"}
            and {k:fixture["original_files"]["BUILD.json"][k] for k in ("bytes","sha256")}==launcher["report"]
            and {k:fixture["original_files"]["hia-agent-read-launcher"][k] for k in ("bytes","sha256")}
                ==pin(files["hia-agent-read-launcher"]), "word fixture producer relation differs")
    require(inventory["components"]=={k:v for k,v in baseline["components"].items() if k!="launcher"}
            and all(c.get("producer")==current["producer"] for c in baseline["components"].values()),
            "baseline component source domains differ")
    offset=176+baseline["launcher_platform"]["bytes"]
    authority=pin(files["hia-agent-read-launcher"][offset:])
    require(authority==installed.get("launcher_authority") and authority!=baseline["authority_image"],
            "actual word authority relation differs")
    value=copy.deepcopy(baseline)
    value.update(schema="hepta.hia.declared-native-word-read-capsule-inputs.v1",profile=WORD_CAPSULE[1],
        authority_image=authority,baseline_authority_image=copy.deepcopy(baseline["authority_image"]),
        baseline_capsule_manifest=pin(baseline_raw),base_inventory=pin(inventory_raw),
        installation_inputs=pin(word_set_raw),installation_source=copy.deepcopy(current["producer"]),
        installation_original_collection=pin(collection),installation_original_physical_manifest=pin(physical_raw),
        installation_original_report=pin(install_raw),launcher_original_fixture=pin(fixture_raw),
        launcher_digest_control=copy.deepcopy(installed["launcher_digest_control"]),
        launcher_source_contract=copy.deepcopy(installed["launcher_source_contract"]))
    value["components"]["launcher"]={"native_compile_or_pack_calls":4,
        "producer":copy.deepcopy(current["producer"]),**{k:copy.deepcopy(launcher[k]) for k in ("schema","profile","report")}}
    value["physical_files"]["hia-agent-read-launcher"]={**copy.deepcopy(installed["physical_files"]["hia-agent-read-launcher"]),"component":"launcher"}
    require(set(value)==set(template), "original word capsule field inventory differs")
    return value

def worker_inputs(template,fixture_template,current,word_set_raw,word_capsule_raw,
                  install_raw,capsule_raw,capsule_bytes,identity_raw,launcher_image,file_contract):
    installed=decode(word_set_raw); selected=decode(word_capsule_raw)
    installation=decode(install_raw); report=decode(capsule_raw)
    current_manifest(installed,current); current_manifest(selected,current)
    header(installation,current,WORD_SET); header(report,current,WORD_CAPSULE,phase=False)
    require(installed.get("schema")==WORD_SET[0]+".inputs"
            and selected.get("schema")=="hepta.hia.declared-native-word-read-capsule-inputs.v1"
            and selected.get("installation_inputs")==pin(word_set_raw)
            and selected.get("installation_original_report")==pin(install_raw)
            and selected.get("installation_source")==current["producer"]
            and report.get("input_manifest")==pin(word_capsule_raw)
            and report.get("release_set")==installation.get("collection")
            and report.get("products")=={"capsule.bin":pin(capsule_bytes),"native-identity.json":pin(identity_raw)}
            and report.get("native_positive_calls")==20 and report.get("native_refusal_calls")==11
            and len(report.get("native_calls",[]))==31
            and report.get("qualification_seconds")==20 and report.get("cleanup_seconds")==3
            and all(report.get(k) is True for k in ("capsule_issued","mappings_closed",
                "all_19_role_images_authenticated","all_27_physical_files_bound_by_collection",
                "original_outputs_reconciled_after_ECHILD")), "complete original word capsule relation differs")
    require(len(installed["physical_files"])==27 and {n:{k:r[k] for k in ("bytes","sha256","mode","kind")}
            for n,r in selected["physical_files"].items()}==installed["physical_files"]
            and pin(launcher_image)=={k:installed["physical_files"]["hia-agent-read-launcher"][k]
                                     for k in ("bytes","sha256")}, "all installed word files required")
    require(type(file_contract) is dict and file_contract.get("resource")=="RLIMIT_FSIZE"
            and file_contract.get("soft_bytes")==file_contract.get("hard_bytes")==67112960
            and file_contract.get("launcher_platform")==selected["launcher_platform"]
            and set(file_contract.get("retained_sources",{}))=={
                "examples/hia_bootstrap/agent_read_launcher_packer.hepta",
                "examples/hia_bootstrap/release_stage_read_adapters/read-store.S",
                "examples/hia_bootstrap/release_stage_read_adapters/read-external.S"},
            "original complete file-resource contract differs")
    value=copy.deepcopy(template)
    for k in ("core","core_snapshot","catalog"): value[k]=copy.deepcopy(current[k])
    value.update(schema=WORD_WORKER[0]+".inputs",profile=WORD_WORKER[1],
        read_set_manifest=pin(word_set_raw),capsule_manifest=pin(word_capsule_raw),
        physical_files=copy.deepcopy(installed["physical_files"]),role_names=copy.deepcopy(installed["role_names"]),
        release_set=copy.deepcopy(installation["collection"]),capsule=pin(capsule_bytes),native_identity=pin(identity_raw),
        file_resource_contract=copy.deepcopy(file_contract),components={
            "capsule":component(capsule_raw,current,WORD_CAPSULE),
            "read_set":component(install_raw,current,WORD_SET)})
    require(all(value.get(k) is False for k in (*FALSE_FIELDS,"python_store_used","python_worker_used","runtime_provider_integrated")),
            "original worker authority boundary differs")
    fixtures=copy.deepcopy(fixture_template)
    require(set(fixtures.get("original_files",{}))=={*HISTORICAL_FILES,"BUILD.json","native-identity.json","installed-hia-agent-read-launcher"},
            "all six original fixture roles required")
    fixtures.update(schema="hepta.hia.declared-word-read-worker-originals.v1",
                    producer=current["producer"]["commit"],tree=current["producer"]["tree"])
    for name,raw in (("BUILD.json",capsule_raw),("native-identity.json",identity_raw),
                     ("installed-hia-agent-read-launcher",launcher_image)):
        row={**encoded(raw),"producer":current["producer"]["commit"]}
        if name=="installed-hia-agent-read-launcher": row["installed_set"]=installation["collection"]["sha256"]
        fixtures["original_files"][name]=row
    require(all(fixtures["original_files"][n]==fixture_template["original_files"][n] for n in HISTORICAL_FILES)
            and fixtures["retained_c245_fixture"]==fixture_template["retained_c245_fixture"]
            and fixtures["retained_original_fixture"]==fixture_template["retained_original_fixture"],
            "historical fixtures must remain byte-identical")
    return value,fixtures
