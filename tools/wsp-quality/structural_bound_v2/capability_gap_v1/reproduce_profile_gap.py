"""Reproduce the installed Safe Core source admission boundary, not a native proof.

Only exact AST definitions for the pinned profile precheck are executed.
The complete Core verifier, ELF decoder and solver are not replaced or claimed.
"""
import argparse,ast,hashlib,json
from pathlib import Path
PIN="e5b5bc6d495a42b9373270c28b6969e0223c622091220780aa14a2fa5a0e6ba5"
NAMES={"WIDTHS","LOANS","OPERATIONS","LIMITS","SafeCoreRejected","require","_profile"}
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--pinned-safe-core-source",required=True)
    ap.add_argument("--output",required=True);args=ap.parse_args()
    raw=Path(args.pinned_safe_core_source).read_bytes()
    assert hashlib.sha256(raw).hexdigest()==PIN
    parsed=ast.parse(raw)
    selected=[]
    for node in parsed.body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id in NAMES for t in node.targets):selected.append(node)
        elif isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name in NAMES:selected.append(node)
    namespace={}
    exec(compile(ast.Module(body=selected,type_ignores=[]),"<exact-pinned-profile-precheck>","exec"),namespace)
    class AdmittedShape:
        structured_bytes=None
        def __init__(self,d):self.d=d
        def as_dict(self):return self.d
    rows=[]
    for opcode in ["int.mul.wrap","int.div.checked","int.shl.checked","int.shr.checked"]:
        name="wsp_profile_gap_"+opcode.replace(".","_")
        p=[{"name":"x","type":"u64"}]
        d={"schema":"hepta.hia.program.v8","module":name,"exports":[name],"functions":[{
          "name":name,"params":p,"returns":["u64"],"effects":["trap"] if opcode.endswith("checked") else [],
          "entry":"entry","blocks":[{"id":"entry","params":p,"ops":[
            {"op":"const","args":[],"attrs":{"value":1},"out":[{"name":"one","type":"u64"}]},
            {"op":opcode,"args":["x","one"],"attrs":{},"out":[{"name":"answer","type":"u64"}]}],
            "term":{"op":"ret","values":["answer"]}}]}]}
        source=Path(args.output).parent/(name+".core.json")
        source.write_text(json.dumps(d,sort_keys=True,separators=(",",":"))+"\n")
        try:namespace["_profile"](AdmittedShape(d))
        except namespace["SafeCoreRejected"] as e:
            reason=str(e)
        else:raise AssertionError(("unexpected_profile_admission",opcode))
        assert reason=="E_HIA_SAFE_CORE: operation lies outside Safe Core: "+opcode
        rows.append({"opcode":opcode,"reason":reason,"core_operations":2,"source":source.name,
                     "source_sha256":hashlib.sha256(source.read_bytes()).hexdigest()})
    result={"schema":"hepta.wsp.safe-core-profile-gap-reproduction.v1",
            "status":"expected_source_profile_rejections_observed",
            "pinned_source_sha256":PIN,"operations":sorted(namespace["OPERATIONS"]),
            "limits":namespace["LIMITS"],"reproductions":rows,
            "scope":"Exact pinned source _profile admission precheck only; no full Core admission, native ELF execution or solver proof is asserted for these minimal fixtures."}
    Path(args.output).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"rejections":len(rows),"output_sha256":hashlib.sha256(Path(args.output).read_bytes()).hexdigest()}))
if __name__=="__main__":main()
