"""Capture source reference tool observations, no installed MCP claim."""
from hashlib import sha256
from pathlib import Path
import json, subprocess, sys, tempfile

ROOT=Path(sys.argv[1]).resolve(strict=True);OUT=Path(sys.argv[2]);assert not OUT.exists()
sys.path.insert(0,str(ROOT))
from hepta.hia_agent_service import HIAAgentService
from hepta.hia_selected_machine_plan_profiles import SCHEMA
from tests.test_hia_agent_tool_discovery import DiscoveredClient

def git(*a):return subprocess.check_output(["git","-C",str(ROOT),*a]).decode().strip()
assert not git("status","--porcelain")
key="selected_machine_plan_source_profiles"
with tempfile.TemporaryDirectory(prefix="hia-source-discovery-observation-") as tmp:
    service=HIAAgentService(Path(tmp)/"state",source_plan_discovery=SCHEMA)
    try:
        c=DiscoveredClient(service.call,page_bytes=2048)
        manifest_ref=c.records[0]["response"]["result"]["manifest"]
        manifest_pages=[r for r in c.records if r["tool"]=="hia_read" and r["arguments"]["artifact"]==manifest_ref]
        manifest_describe=c.records[0]
        plans=c.call("hia_describe",{"section":"plans"})
        plan_record=c.records[-1]
        ref=c.manifest["resources"][key]
        assert ref in plans["result"]["resources"]
        begin=len(c.records);raw=c.read(ref);reads=c.records[begin:]
        assert len(reads)>1 and raw==(ROOT/"docs/HIA_SELECTED_MACHINE_PLAN_SOURCE_PROFILES.json").read_bytes()
        observation={"schema":"hepta.audit.reference-source-plan-discovery-observation.v1",
            "source_commit":git("rev-parse","HEAD"),"source_tree":git("rev-parse","HEAD^{tree}"),
            "reference_source_service":True,"installed_mcp_qualified":False,
            "catalog_sha256":c.catalog_sha256,"manifest_describe":manifest_describe,
            "manifest_pages":manifest_pages,"plans_describe":plan_record,"descriptor_pages":reads,
            "descriptor_sha256":sha256(raw).hexdigest(),
            "actual_tool_count":len(c.tools),"production_activated":False}
        OUT.write_text(json.dumps(observation,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"catalog_sha256":c.catalog_sha256,"descriptor_sha256":observation["descriptor_sha256"],
                          "manifest_pages":len(manifest_pages),"descriptor_pages":len(reads),"tools":len(c.tools)},sort_keys=True))
    finally:service.close()
