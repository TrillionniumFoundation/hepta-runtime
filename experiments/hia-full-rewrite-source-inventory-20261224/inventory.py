"""Exact tracked implementation inventory, not a percent-complete estimate."""
if not __debug__:
    raise SystemExit("inventory requires active assertions")

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import json,subprocess,sys

def run(root,*a,**kw):return subprocess.check_output(["git","-C",str(root),*a],**kw)

def files(root,commit):
    data=run(root,"ls-tree","-r","-l","-z",commit);rows=[]
    for row in data.split(b"\0"):
        if not row:continue
        head,path=row.split(b"\t",1)
        mode,kind,blob,size=head.decode().split()
        if kind=="blob":rows.append({"path":path.decode(),"mode":mode,"git_blob":blob,"bytes":int(size)})
    return rows

def verify_commit(root,commit):
    assert len(commit)==40 and run(root,"rev-parse",commit+"^{commit}").decode().strip()==commit
    return run(root,"rev-parse",commit+"^{tree}").decode().strip()

def hepta_domain(path):
    if path.startswith("hepta/") and path.endswith(".py"):return "host_python_package"
    if path.startswith("rust/") and path.endswith(".rs"):return "rust_bridge_or_other_rust"
    if path.startswith("examples/hia_bootstrap/") and path.endswith(".hepta"):return "hia_bootstrap_source"
    if path.startswith("examples/") and path.endswith(".hepta"):return "hia_other_example_source"
    if path.startswith("tools/") and path.endswith(".py"):return "host_authoring_tools"
    return None

def runtime_domain(path):
    if path.startswith("src/") and path.endswith(".rs"):
        rel=path[len("src/"):]
        if rel.startswith("mcp/runtime/"):return "rust_mcp_runtime"
        if rel.startswith("mcp/fs/"):return "rust_mcp_fs"
        if rel.startswith("mcp/weight_semantic/"):return "rust_mcp_weight_semantic"
        if rel.startswith("mcp/"):return "rust_mcp_other"
        return "rust_other_active"
    if path.startswith("hia/src/") and path.endswith(".rs"):return "compact_runtime_rust"
    if path.startswith("src/") and path.endswith(".py"):return "active_runtime_python"
    if path.startswith("deploy/") and path.endswith(".py"):return "deployment_and_source_preflight_python"
    if path.startswith("hia/authoring/") and path.endswith(".hepta"):return "hia_native_authoring_source"
    if path.startswith("hia/authoring/") and path.endswith(".pseudo"):return "hia_authoring_pseudocode"
    return None

def inventory(root,commit,domain):
    tree=verify_commit(root,commit);all_rows=files(root,commit);out=[];count=defaultdict(lambda:{"files":0,"bytes":0})
    for row in all_rows:
        group=domain(row["path"])
        if group is None:continue
        out.append({"domain":group,**row});count[group]["files"]+=1;count[group]["bytes"]+=row["bytes"]
    return {"commit":commit,"tree":tree,"all_tracked_blobs":len(all_rows),
            "domains":dict(sorted(count.items())),"files":sorted(out,key=lambda v:(v["domain"],v["path"]))}

if __name__=="__main__":
    hp=Path(sys.argv[1]);rp=Path(sys.argv[2]);target=Path(sys.argv[5]);assert not target.exists()
    h=inventory(hp,sys.argv[3],hepta_domain);r=inventory(rp,sys.argv[4],runtime_domain)
    hc=run(hp,"show",sys.argv[3]+":docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    rc=run(rp,"show",sys.argv[4]+":src/mcp/hia_tool_catalog.json")
    assert hc==rc
    current=json.loads(hc);compact=json.loads(run(rp,"show",sys.argv[4]+":hia/src/mcp/hia_tool_catalog.json"))
    hnames={t["name"] for t in current["tools"]};cnames={t["name"] for t in compact["tools"]}
    result={"schema":"hepta.audit.full-rewrite-source-inventory.v1","hepta":h,"runtime":r,
            "current_catalog_sha256":sha256(hc).hexdigest(),"current_tool_count":len(hnames),
            "compact_tool_count":len(cnames),"compact_missing_tools":sorted(hnames-cnames),
            "is_completion_percentage":False,"production_qualified":False,
            "classification":"lexical tracked source directory and extension inventory; source size is not equivalent functional ownership or rewrite completion"}
    target.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"hepta":h["domains"],"runtime":r["domains"],"current":len(hnames),"compact":len(cnames)},sort_keys=True))
