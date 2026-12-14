#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author a distinct HIA receiver for retained original root custody."""
import argparse,hashlib,json,os,types
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
SUPPORT="2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT="1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("runtime","hepta","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True);a.output=a.output.absolute()
    assert not a.output.exists();a.output.mkdir()
    support_raw=(root/"authoring/public_publication_v1/source_support.py").read_bytes()
    assert pin(support_raw)["sha256"]==SUPPORT
    support=types.ModuleType("root_custody_source_support")
    exec(compile(support_raw,"source_support.py","exec",dont_inherit=True),support.__dict__)
    source=(root/"native/ssh_capture_future.hepta").read_bytes();assert pin(source)["sha256"]==IMPORT
    pseudo=Path(__file__).with_name("root_custody.pseudo").read_bytes()
    constants=dict(SHORT=0xFFFFFFFE,INVALID=0xFFFFFFFF,MAXIMUM=0xFFFFFFFFFFFFFFFF)
    magic={"REQUEST":"HRCUQ001","RESULT":"HRCUR001","STATE":"HRCU0001",
           "ROOT_NATIVE":"HSRA0001","ROOT_TRANSFERRED":"HRACT001",
           "ROOT_STATE":"HSMR0001","ROOT_RESULT":"HSMRR001","PARENT_RESULT":"HSMOR001"}
    constants.update({k:int.from_bytes(v.encode(),"little") for k,v in magic.items()})
    raw,aliases,proof=support.compile_new(support.tools(a.hepta),source,
        dict(read64="f4",get="f5",put="f6"),pseudo.decode(),constants,"runtime_root_custody")
    proof.update(schema="hepta.runtime.root-custody-author.v1",aliases=aliases,author=pin(Path(__file__).read_bytes()),
        pseudo=pin(pseudo),source_support=pin(support_raw),
        input_bytes=140672,workspace_bytes=147456,output_bytes=256,
        original_root_policy_unchanged=True,original_root_workspaces_never_reset=True,
        receiver_retains_complete_original_root_and_parent_result=True,
        runtime_python_required=False,runtime_c_required=False,runtime_rust_required=False,
        actual_native_qualified=False,retained_root_error_custody_qualified=False,
        public_hub_integrated=False,production_activated=False)
    (a.output/"root_custody.hepta").write_bytes(raw)
    (a.output/"root_custody_composition.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:proof[k] for k in ("source","functions","blocks","operations")}))
if __name__=="__main__":
    os.umask(0o022);main()
