"""Source-byte and AST inspection only; never import any sweep module."""
from pathlib import Path
import ast,hashlib,json,sys,time
ROOT=Path("/dev/shm/global_axis_root_value_sourceprep_5177_v1")
SRC=ROOT/"source_v1"
EXPECT="ab4e4909daa61cbbb185f35c77e2c2f45f7a76df361e74f98fe4d093e8a9aaf2"
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
start=time.monotonic();raw=(SRC/"SOURCE_SEAL.json").read_bytes()
assert ident(raw)["sha256"]==EXPECT
seal=json.loads(raw)
assert {p.name for p in SRC.iterdir()}==set(seal["files"])|{"SOURCE_SEAL.json"}
checks=[];total=len(raw);modules=[]
for name,pin in sorted(seal["files"].items()):
    b=(SRC/name).read_bytes();assert ident(b)==pin
    total+=len(b);checks.append({"file":name,**pin})
    if name.endswith(".py"):
        tree=ast.parse(b.decode(),filename=name)
        banned={"numpy","scipy","torch","ctypes","highspy"}
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                assert all(a.name.split(".")[0] not in banned for a in node.names)
            if isinstance(node,ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in banned
        modules.append(name)
pins=json.loads((SRC/"INPUT_PINS.json").read_bytes())
protocol=json.loads((SRC/"PROTOCOL_FROZEN.json").read_bytes())
assert len(pins["roles"])==76 and sum(p["bytes"] for p in pins["roles"].values())==2995880
assert protocol["input_pins"]==ident((SRC/"INPUT_PINS.json").read_bytes())
assert protocol["qualification"]["new_checks"]==11
assert len(modules)==14 and len(checks)+1==22
result={"status":"PASS_SOURCE_BYTES_AND_AST_ONLY","source_seal":ident(raw),
    "files_verified":22,"source_bytes":total,"Python_modules_AST_parsed":14,
    "files":checks,"modules":modules,"elapsed_seconds":time.monotonic()-start,
    "execution_scope":{"producer_imports":0,"qualification_runs":0,"original_role_reads":0,
        "model":0,"solver":0,"value_DP_or_incremental_updates":0,"native":0},
    "executable":str(Path(sys.executable).resolve())}
out=ROOT/"preparation"/"AST_AND_BYTES.json"
with out.open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
print(json.dumps({"status":result["status"],"receipt":str(out),"identity":ident(out.read_bytes())}))
