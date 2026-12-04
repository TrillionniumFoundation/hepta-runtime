#!/usr/bin/env python3
"""Construct the complete public graph using the same installed captured span.

The entire previous builder and all 1,539 retained inputs remain exact. This
successor selects the bounded configuration relay and the independently
qualified NativeJobs configuration leaves, with all old public gates retained.
"""
from __future__ import annotations
import hashlib,importlib.util,json,stat,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import public_hia_owner_build as original_public
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
PRIOR={"bytes":31103,"sha256":"48538a28a4f13eaa8d67d08de51138e95e7d307d590767d58486f616c931efff"}
EDITS=json.loads("[[\"(\\\"hia_gateway\\\", \\\"public_hia_owner_gateway\\\", \\\"batch-plan.v1\\\")\",\"(\\\"hia_gateway\\\", \\\"public_hia_borrowed_gateway\\\", \\\"batch-plan.v1\\\")\"],[\"(\\\"hia_hub\\\", \\\"public_hia_owner_hub\\\", \\\"history.v1\\\")\",\"(\\\"hia_hub\\\", \\\"public_hia_borrowed_hub\\\", \\\"history.v1\\\")\"],[\"MEMBERS = [(name, {\\\"owner\\\": \\\"public_hia_held_configuration\\\",\\n                   \\\"mcp\\\": \\\"public_hia_owner_frontend\\\"}.get(name, source), profile)\",\"MEMBERS = [(name, {\\\"owner\\\": \\\"public_hia_borrowed_configuration\\\",\\n                   \\\"json\\\": \\\"process_config_json\\\", \\\"validation\\\": \\\"process_config_validation\\\",\\n                   \\\"identity\\\": \\\"process_config_identity\\\", \\\"rea_profiles_value\\\": \\\"process_config_rea_profiles_value\\\",\\n                   \\\"mcp\\\": \\\"public_hia_owner_frontend\\\"}.get(name, source), profile)\"],[\"    \\\"scripts/runtime_mcp_configuration_borrow.S\\\",\\n    \\\"scripts/runtime_mcp_hia_owner_bridge.S\\\",\",\"    \\\"scripts/runtime_mcp_configuration_borrow.S\\\",\\n    \\\"scripts/runtime_mcp_configuration_snapshot_borrow.S\\\",\\n    \\\"scripts/runtime_mcp_hia_owner_borrowed_bridge.S\\\",\"],[\"    \\\"asm/public_hia_owner_hub.S\\\",\",\"    \\\"asm/public_hia_owner_hub_borrowed.S\\\",\"],[\"    source += \\\"\\\\n\\\".join((root / boundary.OUTPUTS.get(name, name)).read_text() for name in prior.BOUNDARIES)\",\"    source += \\\"\\\\n\\\".join((root / (\\\"scripts/runtime_mcp_hia_owner_borrowed_extra_engine.S\\\" if name == \\\"scripts/runtime_mcp_extra_engine.S\\\" else boundary.OUTPUTS.get(name, name))).read_text() for name in prior.BOUNDARIES)\"],[\"        \\\"host_slots_installed\\\": False, \\\"private_slots\\\":109,\\\"private_engine_bytes\\\":16384,\",\"        \\\"configuration_capture_profile\\\": 3, \\\"configuration_queries\\\": [17,18,19],\\n        \\\"configuration_copy_chunk_bytes\\\": 65536, \\\"service_large_configuration_qualified\\\": False,\\n        \\\"whole_original_public_builder_inverse\\\": True,\\n        \\\"host_slots_installed\\\": False, \\\"private_slots\\\":109,\\\"private_engine_bytes\\\":16384,\"]]")
MANIFEST="native/public_hia_borrowed_sources.json"
def require(value,message):
    if not value:raise ValueError(message)
def derive():
    path=ROOT/"scripts/public_hia_owner_build.py";raw=path.read_bytes()
    require(PIN(raw)==PRIOR,"Whole original public builder differs")
    text=raw.decode()
    for before,after in EDITS:
        require(text.count(before)==1,"Public successor construction anchor differs")
        text=text.replace(before,after,1)
    inverse=text
    for before,after in reversed(EDITS):
        require(inverse.count(after)==1,"Public successor inverse anchor differs")
        inverse=inverse.replace(after,before,1)
    require(inverse.encode()==raw,"Whole original public builder is not recovered")
    namespace={"__file__":str(path),"__name__":"complete_borrowed_public_constructor"}
    exec(compile(text,str(path),"exec",dont_inherit=True),namespace)
    return namespace
_NAMESPACE=derive()
def source_check(root):
    root=root.resolve(strict=True)
    prior=original_public.source_check(root)
    raw=(root/MANIFEST).read_bytes();current=json.loads(raw)
    require(current.get("schema")=="hepta.runtime.public-hia-borrowed.source-closure.v1","Captured-span source closure schema differs")
    require(current.get("whole_prior_builder")==PRIOR and current.get("prior_public_manifest")==prior["manifest"],"Whole original public endpoint differs")
    require(type(current.get("sources")) is dict,"Captured-span source inventory differs")
    expected=current["sources"]
    required={MANIFEST,"scripts/public_hia_borrowed_build.py","authoring/public_hia_owner/author_borrowed_boundary.py",
              "native/public_hia_borrowed_boundary_composition.json","scripts/runtime_mcp_hia_owner_borrowed_extra_engine.S",
              "native/host_config_projection_owner.hepta","authoring/host_inspection/author_config_projection.py",
              "authoring/process_owner/config_sources.json","authoring/process_owner/config_author.py",
              *(_NAMESPACE["BOUNDARY_FILES"]),*("native/"+source+".hepta" for _,source,_ in _NAMESPACE["MEMBERS"])}
    covered=set(expected)|set(prior["files"])|set(prior["original"]["files"])|{MANIFEST}
    require(required<=covered,"Captured-span source closure omits a production input")
    for name,pin in expected.items():
        relative=Path(name);path=root/relative
        require(not relative.is_absolute() and ".." not in relative.parts and relative.as_posix()==name and path.resolve()==path,"Successor source path escaped")
        info=path.lstat();require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o644,"Successor source is not an ordinary original-mode file: "+name)
        require(PIN(path.read_bytes())==pin,"Complete captured-span source differs: "+name)
    inputs=json.loads((root/"authoring/process_owner/config_sources.json").read_bytes())
    require(inputs["schema"]=="hepta.runtime.native-jobs-config-source-closure.v1","Complete NativeJobs configuration closure differs")
    for name,pin in inputs["sources"].items():
        require(name in covered and PIN((root/name).read_bytes())==pin,"Complete qualified configuration input differs: "+name)
    original_public.author(root,"authoring/public_hia_owner/author_borrowed_boundary.py")
    return {"schema":current["schema"],"manifest":PIN(raw),"files":{**prior["files"],**expected},
            "original":prior["original"],"retained_public":prior,"whole_prior_builder_inverse":True,
            "selected_configuration_fields":20,"capture_profile":3}
_NAMESPACE["source_check"]=source_check
build=_NAMESPACE["build"]
main=_NAMESPACE["main"]
MEMBERS=_NAMESPACE["MEMBERS"]
EXTRA=_NAMESPACE["EXTRA"]
checked_service=_NAMESPACE["checked_service"]
checked_certificate=_NAMESPACE["checked_certificate"]
def __getattr__(name):
    if name in _NAMESPACE:return _NAMESPACE[name]
    raise AttributeError(name)
if __name__=="__main__":main()
