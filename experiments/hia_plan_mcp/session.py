"""Real read-only MCP round trip from discovery through an explicit caller edit."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
from jsonschema import Draft202012Validator

HERE=Path(__file__).resolve().parent
ROOT=Path(sys.argv[1]).resolve(strict=True)
START=[sys.executable,"-I","-S","-B",str(HERE/"preview.py"),"--checkout",str(ROOT)]
CLI=[sys.executable,"-I","-S","-B",str(ROOT/"tools/hia_plan_text.py")]
HEAD="1f4cca1f35bd5ee2b93d5c3d8b9e92b676192636"
assert __debug__ and sys.flags.isolated and sys.dont_write_bytecode
src=(HERE/"branches.hepta").read_text()
candidate=(HERE/"branches.hiamachine").read_text()
history=[]
def send(i,method,params):
    msg=dict(jsonrpc="2.0",method=method,params=params)
    if i is not None:
        msg["id"]=i
    server.stdin.write(json.dumps(msg).encode()+b"\n")
    server.stdin.flush()

def receive(count=1):
    result={}
    for _ in range(count):
        row=json.loads(server.stdout.readline())
        assert row["jsonrpc"]=="2.0" and row["id"] not in result
        result[row["id"]]=row
    return result

def call(i,tool,args):
    send(i,"tools/call",dict(name="hia_v5_"+tool,arguments=args))

def take(row,expected=True):
    result=row["result"]
    out=result["structuredContent"]
    schema.validate(out)
    assert out==json.loads(result["content"][0]["text"])
    assert result["isError"] is (not expected)
    assert out["ok"] is expected and out["hepta"]==HEAD
    assert out["executed"] is out["published"] is out["deployment_authority"] is False
    history.append({"id":row["id"],"ok":expected})
    return out["result" if expected else "diagnostic"]

def single(i,tool,d,ok=True):
    call(i,tool,d)
    return take(receive()[i],ok)

def rejection(i,tool,d):
    call(i,tool,d)
    assert receive()[i]["error"]["code"]==-32602
    history.append(dict(id=i,rejected_schema=True))

def start():
    global server,schema
    server=sp.Popen(START,stdin=sp.PIPE,stdout=sp.PIPE,env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    send(0,"initialize",dict(protocolVersion="2025-11-25",capabilities={},clientInfo=dict(name="plan-test",version="1")))
    assert receive()[0]["result"]["serverInfo"]["name"]=="hia-v5-plan-review"
    send(None,"notifications/initialized",{})
    send(1,"tools/list",{})
    listing=receive()[1]["result"]["tools"]
    assert [t["name"] for t in listing]==["hia_v5_"+s for s in ("profile","template","choices","check")]
    for t in listing:
        Draft202012Validator.check_schema(t["inputSchema"])
        Draft202012Validator.check_schema(t["outputSchema"])
        assert t["annotations"]["readOnlyHint"]
    schema=Draft202012Validator(listing[0]["outputSchema"])
    assert all(t["outputSchema"]==listing[0]["outputSchema"] for t in listing)
    return listing

def close():
    server.stdin.close()
    assert not server.stdout.read() and server.wait(timeout=15)==0

try:
    listing=start()
    cap=single(2,"profile",{})
    assert cap["next_call"]=={"name":"hia_v5_template","arguments":{"source":src}}
    draft=single(3,"template",cap["next_call"]["arguments"])
    template=draft["sidecar"]
    assert template==sp.check_output([*CLI,"template",HERE/"branches.hepta"]).decode()
    path="/functions/1/blocks/2/ops/1"
    a=dict(source=src,sidecar=template,core_path=path)
    b=dict(source=src,sidecar=candidate,core_path=path)
    for i,req in [(4,a),(5,b)]:
        call(i,"check",req)
    twin=receive(2)
    base=take(twin[4])
    picked=take(twin[5])
    assert base["core_sha256"]==picked["core_sha256"] and base["object_sha256"]!=picked["object_sha256"]
    assert picked["machine_text_bytes"]==528 and base["machine_text_bytes"]==536
    assert picked["node"]["path"]==path and picked["node"]["source"]["line"]==17
    obj=sp.check_output([*CLI,"object",HERE/"branches.hepta",HERE/"branches.hiamachine"])
    assert sha256(obj).hexdigest()==picked["object_sha256"]
    bad=candidate.replace("flag r12","flag rbx")
    assert single(6,"check",dict(source=src,sidecar=bad),False)["code"]=="E_HIA_MACHINE_PLAN"
    edits=single(7,"choices",dict(source=src,sidecar=bad,function="choose",value="flag"))
    assert edits["admissible"]==["stack","r12","r13","r14","r15"]
    assert bad.replace("flag rbx","flag r12")==candidate
    short=single(8,"check",dict(b,sidecar=candidate.replace("text 2147483647","text 527")),False)
    assert short["minimum"]==528
    assert single(9,"check",dict(b,source="# changed\n"+src),False)["code"]=="syntax"
    assert single(10,"check",dict(b,core_path=path+"0"),False)["code"]=="E_UNMAPPED"
    for i,key in enumerate(("path","execution","raw","argv","environment","output"),11):
        rejection(i,"check",{**b,key:"forbidden"})
    rejection(17,"template",{"source":"a"*32769})
    rejection(18,"choices",dict(b,function="choose",value="flag"))
    rejection(19,"template",dict(source=src,borrowed=dict(function="bad",extent="01")))
    close()
    assert listing==start()
    replay=single(20,"check",b)
    assert replay==picked
    close()
finally:
    if "server" in globals() and server.poll() is None:
        server.terminate()
        server.wait(timeout=10)
print(json.dumps(dict(hepta=HEAD,tools=[v["name"] for v in listing],calls=history,
                     baseline=base,candidate=picked,edits=edits,limit=short,cold_restart_identical=True),
                 sort_keys=True,indent=2))
