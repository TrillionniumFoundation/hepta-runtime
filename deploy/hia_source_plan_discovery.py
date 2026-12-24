"""Read-only source-pair preflight for selected plan discovery artifacts.

Verifies an actual *reference source service* observation against exact source
Git bytes and current Runtime tool catalog. Does not register any tool,
provide native execution authority, or certify an installed Worker.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT/"src/mcp/hia_tool_catalog.json"
CORE_CATALOG = "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
DESCRIPTOR = "docs/HIA_SELECTED_MACHINE_PLAN_SOURCE_PROFILES.json"
RESOURCE_KEY = "selected_machine_plan_source_profiles"
SCHEMA = "hepta.hia.selected-machine-plan-source-profiles.v1"
OBSERVATION = "hepta.audit.reference-source-plan-discovery-observation.v1"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique(data):
    def pairs(rows):
        out={}
        for k,v in rows:
            require(k not in out,"duplicate JSON keys")
            out[k]=v
        return out
    return json.loads(data,object_pairs_hook=pairs)


def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args])


def exact_source_file(core,commit,path):
    raw=git(core,"show",commit+":"+path)
    require((core/path).read_bytes()==raw, "live source bytes differ from exact Git blob: "+path)
    return raw


def verify(core_source, expected_commit, observation, *, runtime_commit=None, runtime_catalog=CATALOG):
    core=Path(core_source).resolve(strict=True)
    require(type(expected_commit) is str and len(expected_commit)==40 and
            all(c in "0123456789abcdef" for c in expected_commit),"exact full Core commit required")
    require(git(core,"rev-parse","HEAD").decode().strip()==expected_commit,
            "Core checkout identity differs")
    require(not git(core,"status","--porcelain").strip(),"Core checkout is not clean")
    actual_tree=git(core,"rev-parse","HEAD^{tree}").decode().strip()
    raw_catalog=Path(runtime_catalog).read_bytes()
    if runtime_commit is None:
        runtime_commit=git(ROOT,"rev-parse","HEAD").decode().strip()
    require(type(runtime_commit) is str and len(runtime_commit)==40 and
            all(c in "0123456789abcdef" for c in runtime_commit),"exact Runtime catalog source commit required")
    require(git(ROOT,"rev-parse",runtime_commit+"^{commit}").decode().strip()==runtime_commit,
            "Runtime catalog source identity differs")
    runtime_tree=git(ROOT,"rev-parse",runtime_commit+"^{tree}").decode().strip()
    require(raw_catalog==git(ROOT,"show",runtime_commit+":src/mcp/hia_tool_catalog.json"),
            "Runtime catalog bytes differ from its exact Git source")
    require(raw_catalog==exact_source_file(core,expected_commit,CORE_CATALOG),
            "Core/Runtime tool catalogs differ")
    catalog=unique(raw_catalog)
    tools={t["name"]:t for t in catalog["tools"]}
    require(len(tools)==len(catalog["tools"])==12 and {"hia_describe","hia_read","hia_slot_status"}<=set(tools),
            "current exact reviewed default tool family required")
    current_sha=sha(raw_catalog)
    desc_raw=exact_source_file(core,expected_commit,DESCRIPTOR)
    checked=unique(desc_raw)
    require(set(checked)=={"catalog","catalog_sha256"} and sha(canonical(checked["catalog"]))==checked["catalog_sha256"],
            "source descriptor canonical digest differs")
    info=checked["catalog"]
    require(info["schema"]==SCHEMA and info["source_tree_only"] is True and
            info["adds_installed_tools"] is False and info["production_activated"] is False and
            len(info["profiles"])==5 and
            all(p["installed_mcp_route"] is False and p["execution_authorized"] is False and
                p["descriptor_is_admission"] is False for p in info["profiles"]),
            "descriptor cannot advertise installed routes or authority")
    require(type(observation) is dict and observation["schema"]==OBSERVATION and
            observation["source_commit"]==expected_commit and observation["source_tree"]==actual_tree and
            observation["catalog_sha256"]==current_sha and observation["reference_source_service"] is True and
            observation["installed_mcp_qualified"] is False and observation["production_activated"] is False and
            type(observation["actual_tool_count"]) is int and observation["actual_tool_count"]==len(tools),
            "source-only observation identity/authority differs")
    def record(r,name):
        require(r["tool"]==name and r["input_schema_validated"] is True,
                "actual record tool or input validation marker differs")
        Draft202012Validator(tools[name]["inputSchema"]).validate(r["arguments"])
        Draft202012Validator(tools[name]["outputSchema"]).validate(r["response"])
        require(r["response"]["status"]=="completed","observation was not completed")
        return r["response"]["result"]
    def read(ref,pages):
        require(type(pages) is list and 1<=len(pages)<=128,"bounded complete reference read needed")
        out=bytearray();cursor=None;seen=set()
        for index,row in enumerate(pages):
            require(index==0 or cursor is not None,"read after terminal cursor")
            result=record(row,"hia_read");args=row["arguments"]
            require(args["catalog_sha256"]==current_sha and args["artifact"]==ref and
                    result["artifact"]==ref and args.get("cursor")==cursor,
                    "reference/cursor/catalog substitution")
            value=result["content"]
            out.extend(value.encode() if result["encoding"]=="utf8" else base64.b64decode(value,validate=True))
            cursor=result["next_cursor"]
            if cursor is not None:
                require(cursor not in seen,"repeated cursor")
                seen.add(cursor)
        require(cursor is None and sha(bytes(out))==ref["sha256"],"incomplete read or resource digest mismatch")
        return bytes(out)
    m=record(observation["manifest_describe"],"hia_describe")
    require(observation["manifest_describe"]["arguments"]=={"section":"manifest"} and
            m["catalog_sha256"]==current_sha and m["next_cursor"] is None,"wrong manifest observation")
    manifest=unique(read(m["manifest"],observation["manifest_pages"]))
    ref=manifest["resources"][RESOURCE_KEY]
    p=record(observation["plans_describe"],"hia_describe")
    require(observation["plans_describe"]["arguments"]=={"section":"plans"} and
            p["catalog_sha256"]==current_sha and p["manifest"]==m["manifest"] and
            p["resources"].count(ref)==1 and p["next_cursor"] is None,"source profile artifact absent or substituted")
    raw=read(ref,observation["descriptor_pages"])
    require(raw==desc_raw and sha(raw)==observation["descriptor_sha256"],
            "reference resource differs from exact source descriptor")
    return {"schema":"hepta.runtime.audit.source-plan-discovery-preflight.v1",
            "status":"PASS","source_commit":expected_commit,"source_tree":actual_tree,
            "runtime_catalog_source_commit":runtime_commit,"runtime_catalog_source_tree":runtime_tree,
            "current_catalog_sha256":current_sha,"descriptor_sha256":sha(raw),
            "descriptor_catalog_sha256":checked["catalog_sha256"],
            "actual_tool_count":len(tools),"source_profile_count":len(info["profiles"]),
            "manifest_pages":len(observation["manifest_pages"]),"descriptor_pages":len(observation["descriptor_pages"]),
            "reference_source_service":True,"installed_mcp_qualified":False,
            "adds_installed_routes":False,"production_activated":False}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-source",required=True)
    parser.add_argument("--core-commit",required=True)
    parser.add_argument("--runtime-commit",required=True)
    parser.add_argument("--observation",required=True)
    args=parser.parse_args()
    print(json.dumps(verify(args.core_source,args.core_commit,unique(Path(args.observation).read_bytes()),runtime_commit=args.runtime_commit),sort_keys=True))
