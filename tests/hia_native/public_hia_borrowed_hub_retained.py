#!/usr/bin/env python3
"""Run every original real-service hub control with the explicit borrowed boundary."""
from __future__ import annotations
import hashlib,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
ORIGINAL="tests/hia_native/public_hia_owner_hub_process.py"
ORIGINAL_PIN={'bytes': 22484, 'sha256': '2fcf0bfa314784e53d13d4be6bbfcd84a4e1fcf2cd098b6640ce31ce82a6725a'}
EDITS=json.loads("[[\"(runtime / \\\"asm/public_hia_owner_hub.S\\\").read_bytes()\",\"args.mechanical_source.read_bytes()\"],[\"    subprocess.run([\\\"as\\\", \\\"--64\\\", str(runtime / \\\"asm/public_hia_owner_hub.S\\\"), \\\"-o\\\", str(obj)], check=True, capture_output=True)\\n\",\"    complete_mechanical = \\\"\\\\n\\\".join(path.read_text() for path in (args.mechanical_source, runtime / \\\"scripts/runtime_mcp_configuration_borrow.S\\\", runtime / \\\"scripts/runtime_mcp_configuration_snapshot_borrow.S\\\"))\\n    (output / \\\"combined.S\\\").write_text(complete_mechanical)\\n    unlinked = output / \\\"hub-unlinked.o\\\"\\n    subprocess.run([\\\"as\\\", \\\"--64\\\", str(output / \\\"combined.S\\\"), \\\"-o\\\", str(unlinked)], check=True, capture_output=True)\\n    subprocess.run([\\\"ld\\\", \\\"-Ttext=0\\\", \\\"--entry=runtime_hia_hub_create\\\", \\\"-o\\\", str(obj), str(unlinked)], check=True, capture_output=True)\\n\"],[\"    run(parser.parse_args())\",\"    parser.add_argument(\\\"--mechanical-source\\\", type=Path, required=True)\\n    run(parser.parse_args())\"]]")
def main():
    runtime=Path(sys.argv[sys.argv.index("--runtime")+1]).resolve(strict=True)
    path=runtime/ORIGINAL;raw=path.read_bytes()
    if {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}!=ORIGINAL_PIN:raise ValueError("Complete original real-service qualification differs")
    text=raw.decode()
    for before,after in EDITS:
        if text.count(before)!=1:raise ValueError("Retained qualification source anchor differs")
        text=text.replace(before,after,1)
    inverse=text
    for before,after in reversed(EDITS):
        if inverse.count(after)!=1:raise ValueError("Retained qualification inverse anchor differs")
        inverse=inverse.replace(after,before,1)
    if inverse.encode()!=raw:raise ValueError("Whole original real-service qualification is not recovered")
    ns={"__file__":str(path),"__name__":"retained_complete_real_service_hub"}
    exec(compile(text,str(path),"exec",dont_inherit=True),ns)
    ns["main"]()
    out=Path(sys.argv[sys.argv.index("--output")+1])
    (out/"complete-original-qualification-inverse.json").write_text(json.dumps({"original":ORIGINAL_PIN,"edits":EDITS,"whole_original_inverse":True,"all_original_cases_and_assertions_unchanged":True},sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main()
