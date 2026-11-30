# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source author for streaming original UniqueJson diagnostics only."""
from pathlib import Path
import argparse,ast,hashlib,importlib.util,json,subprocess,sys
H=lambda b:hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser()
    for n in("runtime","reference-runtime","hepta","output"):ap.add_argument("--"+n,type=Path,required=True)
    a=ap.parse_args();r=a.runtime.resolve(strict=True);s=a.reference_runtime.resolve(strict=True);sys.dont_write_bytecode=True
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=a.hepta,text=True).strip()=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
    paths={"author":Path(__file__),"body":Path(__file__).with_name("rea_unique_json_error_source.py.txt"),"original_literals":r/"scripts/author_serde_error.py","support":s/"authoring/public_publication_v1/source_support.py","source":r/"native/rea_unique_json.hepta"}
    inputs={k:p.read_bytes()for k,p in paths.items()}
    assert H(inputs["original_literals"])=="3cd37ab678749ac0908feca4ccdfd104dc975d3fbf83be15f4f9d2ba6fb11dbd"
    assert H(inputs["support"])=="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
    old=next(ast.literal_eval(n.value)for n in ast.parse(inputs["original_literals"]).body if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=="LITERALS"for t in n.targets))
    lits={k:v for k,v in old.items()if 1<=k<=23 or k in(200,201)}
    lits.update({106:b"duplicate JSON member ",202:b"JSON object contains duplicates or invalid fields: ",203:b"REA evidence must have no duplicate JSON object keys: "})
    code=inputs["body"].decode()+"\ndef literal_size(code:u64) -> u64:\n    value = 0\n"
    for k,v in sorted(lits.items()):code+=f"    value = choose(code == {k}, {len(v)}, value)\n"
    code+="    return value\n\ndef literal_word(code:u64, index:u64) -> u64:\n    key = (code << 16) | index\n    value = 0\n"
    for k,v in sorted(lits.items()):
        for at in range(0,len(v),8):code+=f"    value = choose(key == {(k<<16)|(at//8)}, {int.from_bytes(v[at:at+8],'little')}, value)\n"
    code+="    return value\n\ndef literal_byte(code:u64, at:u64) -> u64:\n    return (literal_word(code, at >> 3) >> ((at & 7) << 3)) & 255\n"
    spec=importlib.util.spec_from_file_location("_unique_error_source_support",paths["support"]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    constants={k:int.from_bytes(v,"little")for k,v in{"ARENA_STATE":b"HRAVDW01","REQUEST":b"HRAUEQ01","RESPONSE":b"HRAUER01","TEXT_STATE":b"HRAUES01"}.items()};constants.update(INVALID=4294967295,CAPACITY=4294967294)
    api=support.tools(a.hepta);raw,names,proof=support.compile_new(api,inputs["source"],{},code,constants,"runtime_rea_unique_json_error")
    proof.update(schema="hepta.runtime.rea-unique-json-error-composition.v1",aliases=names,constants=constants,input_files={k:{"path":str(paths[k]),"bytes":len(v),"sha256":H(v)}for k,v in inputs.items()},scope="streaming exact original serde diagnostic text, duplicate key bytes, raw-byte line and column, helper and public context prefixes",private_request_offsets=[1024,1088],private_state_offsets=[1152,1280],native_qualified=False,public_qualified=False,whole_qualified=False)
    a.output.mkdir(mode=0o700,exist_ok=False);(a.output/"rea_unique_json_error.hepta").write_bytes(raw);(a.output/"composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n");(a.output/"generated-source.py.txt").write_text(code)
    for k,v in inputs.items():(a.output/("input-"+k)).write_bytes(v)
    assert all(paths[k].read_bytes()==v for k,v in inputs.items())
    print(json.dumps({"source":proof["source"],"functions":proof["functions"],"blocks":proof["blocks"],"operations":proof["operations"],"native_qualified":False}))
if __name__=="__main__":main()
