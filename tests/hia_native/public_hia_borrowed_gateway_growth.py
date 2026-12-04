#!/usr/bin/env python3
"""Retain all 154 initial-growth cases for the captured-span gateway."""
from pathlib import Path
import hashlib,json,sys
EDITS=json.loads("[[\"== struct.pack(\\\"<3Q\\\", WORD(b\\\"HRCFGQ01\\\"), 17, 0)\",\"== struct.pack(\\\"<3Q\\\", WORD(b\\\"HRCFGQ01\\\"), 19, 0)\"],[\"\\\"native/public_hia_owner_gateway.hepta\\\"\",\"\\\"native/public_hia_borrowed_gateway.hepta\\\"\"],[\"\\\"native/public_hia_owner_gateway_composition.json\\\"\",\"\\\"native/public_hia_borrowed_gateway_composition.json\\\"\"],[\"first_query_opcode=17\",\"first_query_opcode=19\"]]")
def main():
    r=Path(sys.argv[sys.argv.index("--runtime")+1]).resolve(strict=True);p=r/"tests/hia_native/public_hia_owner_gateway_growth.py";raw=p.read_bytes()
    if len(raw)!=10331 or hashlib.sha256(raw).hexdigest()!="cde05c535cb64d149c9970cf441149e2bf9b700bc5757823dc36981e08abdf9e":raise ValueError("Whole original 154-case qualification differs")
    text=raw.decode()
    for before,after in EDITS:
        if text.count(before)<1:raise ValueError("Gateway successor test anchor differs")
        text=text.replace(before,after)
    inverse=text
    for before,after in reversed(EDITS):inverse=inverse.replace(after,before)
    if inverse.encode()!=raw:raise ValueError("Whole original gateway qualifier is not recovered")
    ns={"__file__":str(p),"__name__":"retained_complete_gateway_growth"};exec(compile(text,str(p),"exec",dont_inherit=True),ns);ns["main"]()
    out=Path(sys.argv[sys.argv.index("--output")+1])
    (out/"whole-original-154-inverse.json").write_text(json.dumps({"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"edits":EDITS,"whole_original_inverse":True,"all_original_case_inputs_preserved":True,"explicit_query_successor":19},sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main()
