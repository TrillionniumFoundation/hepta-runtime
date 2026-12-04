#!/usr/bin/env python3
"""Execute the complete retained public gate against the captured-span constructor."""
from __future__ import annotations
import hashlib,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
CASES={
 "stdio":("tests/hia_native/public_hia_owner_stdio.py",17940,"204fc471ed641e1e365bfe9a0889fc8e637677bde1ec0017a46d78ff9365d9d8"),
 "wire":("tests/hia_native/public_hia_owner_wire_stdio.py",16341,"1b1c676727b589c527caa363be1f7c4a7b5dfeee4721f7e9360cfc6e25a1c505"),
 "certificate":("tests/hia_native/public_hia_owner_certificate_stdio.py",11989,"5b8304f4fb41d7ec5cfa049c33667cd967c12f7053652153795dd1f6826a8008")}
def main():
    which=sys.argv.index("--gate");gate=sys.argv[which+1];del sys.argv[which:which+2]
    relative,size,sha=CASES[gate]
    runtime=Path(sys.argv[sys.argv.index("--runtime")+1]).resolve(strict=True)
    path=runtime/relative;raw=path.read_bytes()
    if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=sha:raise ValueError("Complete original public qualification differs")
    text=raw.decode();before="import public_hia_owner_build as ";after="import public_hia_borrowed_build as "
    if text.count(before)!=1:raise ValueError("Exact original constructor selector differs")
    text=text.replace(before,after,1)
    if text.replace(after,before,1).encode()!=raw:raise ValueError("Whole original qualification is not recovered")
    ns={"__file__":str(path),"__name__":"retained_complete_public_"+gate}
    exec(compile(text,str(path),"exec",dont_inherit=True),ns);ns["main"]()
    output=Path(sys.argv[sys.argv.index("--output")+1])
    (output/"whole-original-public-gate-inverse.json").write_text(json.dumps({"gate":gate,"source":relative,"bytes":size,"sha256":sha,"whole_original_inverse":True,"original_all_cases_and_assertions_unchanged":True,"only_constructor_source_binding_selector_changed":True},sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main()
