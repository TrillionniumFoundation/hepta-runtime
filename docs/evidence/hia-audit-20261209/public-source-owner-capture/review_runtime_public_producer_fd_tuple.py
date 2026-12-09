"""Independently review the complete public-source FD correction tuple."""
from hashlib import sha1, sha256
import ast
import copy
import json
import os
from pathlib import Path
import stat
import subprocess

root = Path("/tmp/hia-runtime-public-producer-20261209-rtp")
source = root / "hia"
reference = "a8ebc6347bd58747e3c46fe83c5da9da58ce3ec8"
evidence = Path("/workspace/scratch/698defb35769/audit-evidence/verifier")
def old(name):
    return subprocess.run(["git","-C",str(root),"--no-replace-objects","show",reference+":hia/"+name],
        env=dict(os.environ,GIT_NO_LAZY_FETCH="1"),capture_output=True,check=True).stdout
def identity(raw):
    return {"bytes":len(raw),"sha256":sha256(raw).hexdigest()}
def pin(raw):
    return {**identity(raw),"git_blob":sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def literal(raw,name):
    matches=[node.value for node in ast.parse(raw).body
             if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id==name for t in node.targets)]
    assert len(matches)==1, name
    return ast.literal_eval(matches[0])
changed = subprocess.run(["git","-C",str(root),"diff","--name-only","--no-ext-diff"],
    capture_output=True,check=True).stdout.decode().splitlines()
expected_changed = sorted("hia/"+p for p in (
    ".github/scripts/hia_native_prepare.py",".github/scripts/hia_runtime_public_source_relation.json",
    "authoring/source_capture_20261209/RELATION.json","docs/hia-source-capture-20261209.md",
    "native/runtime_mcp_sources.json","scripts/hia_native_public_source.py","tests/test_hia_source_capture.py"))
assert sorted(changed)==expected_changed
regeneration=json.loads(Path("/workspace/scratch/698defb35769/audit-evidence/runtime/public-source-owner-fix/REGENERATION.json").read_bytes())
for name,expected in regeneration["generated"].items():
    path=source/name
    info=path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and path.resolve(strict=True)==path
    assert pin(path.read_bytes())==expected, name

relation_name="authoring/source_capture_20261209/RELATION.json"
old_relation=json.loads(old(relation_name))
relation=json.loads((source/relation_name).read_bytes())
assert set(relation)==set(old_relation)|{"public_source_owner"}
assert all(relation[k]==v for k,v in old_relation.items())
proof=relation["public_source_owner"]
name="scripts/hia_native_public_source.py"
current=(source/name).read_text()
lines=[line for line in current.splitlines(keepends=True) if line.startswith("MAP_PIN = ")]
assert len(lines)==1
normalized=current.replace(lines[0],proof["prior_map_pin_line"],1)
assert identity(normalized.encode())==proof["corrected_with_prior_map_pin"]
inverse=normalized
for change in reversed(proof["changes"]):
    assert inverse.count(change["after"])==1
    inverse=inverse.replace(change["after"],change["before"],1)
assert inverse.encode()==old(name)
assert identity(inverse.encode())==proof["prior"]
assert pin(inverse.encode())["git_blob"]==proof["prior_git_blob"]
forward=inverse
for change in proof["changes"]:
    assert forward.count(change["before"])==1
    forward=forward.replace(change["before"],change["after"],1)
assert forward==normalized
map_name=".github/scripts/hia_runtime_public_source_relation.json"
map_raw=(source/map_name).read_bytes()
assert literal(current,"MAP_PIN")==identity(map_raw)
previous_map=json.loads(old(map_name))
mapping=json.loads(map_raw)
map_updates={relation_name,"docs/hia-source-capture-20261209.md","tests/test_hia_source_capture.py"}
assert set(mapping["additions"])==set(previous_map["additions"])
for name in map_updates:
    expected={**pin((source/name).read_bytes()),"mode":stat.S_IMODE((source/name).stat().st_mode)}
    assert mapping["additions"][name]==expected
    previous_map["additions"][name]=expected
assert previous_map==mapping

binding_name="native/runtime_mcp_sources.json"
previous_binding=json.loads(old(binding_name))
binding=json.loads((source/binding_name).read_bytes())
assert set(binding["sources"])==set(previous_binding["sources"])
assert len(binding["sources"])==2612
binding_updates=map_updates|{map_name,"scripts/hia_native_public_source.py"}
for name in binding_updates:
    expected=identity((source/name).read_bytes())
    assert binding["sources"][name]==expected
    previous_binding["sources"][name]=expected
previous_binding["public_hia_service_extension"]["source_relation"]=identity(map_raw)
assert previous_binding==binding
assert not binding["public_hia_service_extension"]["current_product_qualified"]

prepare_name=".github/scripts/hia_native_prepare.py"
prepare=(source/prepare_name).read_bytes()
old_prepare=old(prepare_name)
def profile_nodes(raw):
    nodes=[node.value for node in ast.parse(raw).body
           if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="NATIVE_PUBLIC_PROFILES" for t in node.targets)]
    assert len(nodes)==1 and isinstance(nodes[0],ast.Dict)
    return {ast.literal_eval(key):value for key,value in zip(nodes[0].keys,nodes[0].values)}
profiles=profile_nodes(prepare)
previous_profiles=profile_nodes(old_prepare)
assert set(profiles)==set(previous_profiles)
for key in profiles:
    if key!="public-host-processes-current-v1":
        assert ast.dump(profiles[key],include_attributes=False)==ast.dump(previous_profiles[key],include_attributes=False), key
current_profile=ast.literal_eval(profiles["public-host-processes-current-v1"])
for kind,name in (("binding",binding_name),("helper","scripts/hia_native_public_source.py"),("map",map_name)):
    assert current_profile[kind]==pin((source/name).read_bytes())
    # Full-prepare comparison below removes the complete current profile block.
old_ast=ast.parse(old_prepare);new_ast=ast.parse(prepare)
for tree in (old_ast,new_ast):
    for node in tree.body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="NATIVE_PUBLIC_PROFILES" for t in node.targets):
            node.value=ast.Constant(value="normalized-current-profiles")
assert ast.dump(old_ast,include_attributes=False)==ast.dump(new_ast,include_attributes=False)
retained=(source/"authoring/current_compiler_master/retained/.github/scripts/hia_native_prepare.py").read_bytes()
inverse=prepare.decode()
for change in reversed(regeneration["prepare_changes"]):
    assert inverse.count(change["after"])==change["count"]==1
    inverse=inverse.replace(change["after"],change["before"],1)
assert inverse.encode()==retained
forward=inverse
for change in regeneration["prepare_changes"]:
    assert forward.count(change["before"])==1
    forward=forward.replace(change["before"],change["after"],1)
assert forward.encode()==prepare
for name in ("native/migration.json","native/README.md",
             "authoring/current_compiler_master/author_admission.py",
             "authoring/current_compiler_master/BASELINE.json",
             "scripts/public_hia_service_compiler.py","scripts/public_hia_service_external.py",
             "scripts/public_current_member_compiler.py","scripts/public_current_service_helper.py"):
    assert (source/name).read_bytes()==old(name), name
report={"schema":"hia.audit.public-source-producer-fd-tuple-review.v1",
    "parent":reference,"changed_paths":changed,"generated":regeneration["generated"],
    "original_relation_keys_28_recovered_inputs_and_four_reader_relations_unchanged":True,
    "public_source_owner_complete_inverse_and_forward_match_actual_parent_git_bytes":True,
    "map_additions_domain_unchanged":True,"map_only_three_declared_rows_changed":True,
    "binding_source_count":2612,"binding_only_five_source_pins_and_map_extension_changed":True,
    "prepare_prior_profiles_and_all_nonprofile_logic_unchanged":True,
    "complete_prepare_inverse_forward_match_retained_original":True,
    "migration_obligations_readme_original_author_baseline_and_four_reader_bytes_unchanged":True,
    "scope":"independent physical bytes and complete source relations; original full test gates are reported separately",
    "archive_controls_300_second_budget_qualified":False,
    "native_or_installed_runtime_qualified":False}
with (evidence/"runtime-public-producer-fd-tuple-review.json").open("x") as stream:
    json.dump(report,stream,indent=2);stream.write("\n")
print(json.dumps({key:value for key,value in report.items() if key!="generated"},indent=2))
