from pathlib import Path
import ast
import hashlib
import json

ROOT = Path("/workspace/scratch/a0c846c577cc/runtime-aggregate-mutation-profile-v1")
BEFORE = ROOT / "before"
AFTER = ROOT / "candidate"
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
        "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
changes={}
def apply(path, edits):
    raw=(BEFORE/path).read_text()
    value=raw
    for old,new,count in edits:
        assert value.count(old)==count,(path,old,value.count(old))
        value=value.replace(old,new)
    inverse=value
    for old,new,count in reversed(edits):
        assert inverse.count(new)==count,(path,"inverse",new,inverse.count(new))
        inverse=inverse.replace(new,old)
    assert inverse==raw
    target=AFTER/path
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_bytes(value.encode())
    changes[path]={"before":pin(raw.encode()),"after":pin(value.encode()),
                   "exact_edits":[{"before":a,"after":b,"count":n} for a,b,n in edits],
                   "whole_forward_inverse":True}
    return value

path=".github/workflows/hia-current-native-original-runtime.yml"
before='            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n            "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_rust_pipeline.py collect \\\n'
after='            --aggregate-mutation-profile hepta.runtime.aggregate-source-mutation-epochs.v1 \\\n'+before
runtime=apply(path,[(before,after,1)])

path=".github/scripts/hia_native_collector_workflow.py"
anchor="# The regular pipeline selects the already reviewed materializer explicitly.\n"
addition=(
    "# Three original aggregate controls retain their original paths and writes.\n"
    "# Only their explicit successful physical-source time epochs are admitted.\n"
    "AGGREGATE_MUTATION_CHANGES = {\n"
    "    'runtime': (("+repr(before)+", "+repr(after)+", 1),),\n"
    "    'shard': (),\n"
    "}\n"
    "for _kind, _changes in AGGREGATE_MUTATION_CHANGES.items():\n"
    "    CHANGES[_kind] += _changes\n\n\n")
derivation=apply(path,[(anchor,addition+anchor,1)])
old_derivation=(BEFORE/path).read_bytes()
oldns={"__name__":"_before"};newns={"__name__":"_after"}
exec(compile(old_derivation,path,"exec"),oldns)
exec(compile(derivation,path,"exec"),newns)
for kind,filename in (("runtime",".github/workflows/hia-current-native-original-runtime.yml"),
                      ("shard",".github/workflows/hia-current-native-original-shard.yml")):
    original=(BEFORE/filename).read_bytes()
    candidate=runtime.encode() if kind=="runtime" else original
    native_before=oldns["transform"](kind,original,inverse=True)
    native_after=newns["transform"](kind,candidate,inverse=True)
    assert native_before==native_after
    assert newns["transform"](kind,native_before)==candidate
    changes[filename]["full_original_inverse_sha256"]=hashlib.sha256(native_after).hexdigest() if filename in changes else None if False else None
# Shard is unchanged and is not a candidate product path.
changes.pop(".github/workflows/hia-current-native-original-shard.yml",None)

path=".github/scripts/hia_current_native_ci.py"
oldsha=hashlib.sha256(old_derivation).hexdigest()
newsha=hashlib.sha256(derivation.encode()).hexdigest()
apply(path,[("TRANSPORT_DERIVATION_SHA256 = "+repr(oldsha),
             "TRANSPORT_DERIVATION_SHA256 = "+repr(newsha),1)])

path=".github/workflows/hia-current-native-integration.yml"
raw=(BEFORE/path).read_text()
trigger="      - '.github/scripts/hia_native_batch_fixture_copy_profile.py'\n"
newtrigger=trigger+"      - '.github/scripts/hia_native_aggregate_mutation_profile.py'\n"+"      - '.github/scripts/test_hia_native_aggregate_mutation_profile.py'\n"
dep="            /tests/check_hia_operator_acceptance_config.py\n"
names=("scripts/compare_hia_runtime_rust.py","scripts/hia_native_rust_pipeline.py",
 "tests/hia_native/check_result_value_evidence.py","tests/hia_native/check_public_registry_evidence.py",
 "scripts/check_result_storage_evidence.py","scripts/hia_native_result_storage_pipeline.py",
 "scripts/result_value_registry.py","tests/hia_native/result_reference/request_result.rs",
 "native/public_tool_dispatch.hepta","native/request_storage_json.hepta")
for name in names:assert "            /"+name+"\n" not in raw,name
deps=dep+"".join("            /"+name+"\n" for name in names)
anchor="      - name: Select only this event head and the checked-in current F/D\n"
step=('          timeout --signal=TERM --kill-after=3s 60s python3 -I -B control/.github/scripts/test_hia_native_aggregate_mutation_profile.py -v \\\n'
      '            > "$RUNNER_TEMP/hia-current-source/aggregate-source-mutation-controls.stdout" \\\n'
      '            2> "$RUNNER_TEMP/hia-current-source/aggregate-source-mutation-controls.stderr"\n')
apply(path,[(trigger,newtrigger,1),(dep,deps,1),(anchor,step+anchor,1)])
# Existing admission functions and the derivation transform are byte-identical.
def definitions(raw):
    text=raw.decode() if isinstance(raw,bytes) else raw
    return {n.name:ast.get_source_segment(text,n) for n in ast.parse(text).body
            if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
assert definitions(old_derivation)==definitions(derivation)
assert definitions((BEFORE/".github/scripts/hia_current_native_ci.py").read_bytes())==definitions((AFTER/".github/scripts/hia_current_native_ci.py").read_bytes())
report={"schema":"hia.aggregate-mutation-workflow-successor.v1","changes":changes,
 "original_budgets_and_commands_preserved":True,
 "profile_selected_only_for_original_collect":True,
 "installed_original_outputs_unchanged":True,
 "native_shard_workflow_unchanged":True,
 "original_derivation_functions_unchanged":True,
 "original_admission_functions_unchanged":True}
(ROOT/"workflow-exact-edits.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({p:{"before":r["before"],"after":r["after"]} for p,r in changes.items()},sort_keys=True))

