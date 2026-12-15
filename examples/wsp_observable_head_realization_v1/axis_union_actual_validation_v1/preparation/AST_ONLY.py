from pathlib import Path
import ast,hashlib,json,time
root=Path("/dev/shm/axis_union_actual_prepare_5177_v1")
source=root/"source_v1"
start=time.monotonic()
def ident(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
seal_raw=(source/"SOURCE_SEAL.json").read_bytes()
seal=json.loads(seal_raw)
assert set(p.name for p in source.iterdir())==set(seal["files"])|{"SOURCE_SEAL.json"}
files={};trees={}
for n,pin in seal["files"].items():
    raw=(source/n).read_bytes()
    assert ident(raw)==pin,n
    files[n]=pin
    if n.endswith(".py"):trees[n]=ast.parse(raw,filename=n)
cost={"source_files":len(files)+1,"Python_AST_files":len(trees),"producer_modules_imported":0,
      "qualification_calls":0,"Hepta_array_decodes":0,"model_DP_solver_native":0}
# Structural preparation only, not execution qualification.
for n in ("validate_actual.py","axis_link.py","axis_contract.py","run_phase.py"):
    assert not any(isinstance(x,ast.ImportFrom) and x.module in
        ("matched_bias_gradient","matched_bias_words","gradient_preparation","stage_a")
        for x in ast.walk(trees[n])),n
result={"status":"PASS_SOURCE_BYTES_AND_AST_ONLY","source_seal":ident(seal_raw),
        "counts":cost,"files":files,"wall_seconds":time.monotonic()-start}
raw=(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n").encode()
(root/"AST_ONLY_RESULT.json").write_bytes(raw)
print(json.dumps({"result":ident(raw),"counts":cost,"source_seal":ident(seal_raw)}))
