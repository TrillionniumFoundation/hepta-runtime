#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit the lstat/getuid result variants with whole command carrier inverse."""
from pathlib import Path
import argparse,hashlib,json
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def outputs(runtime):
 r=runtime.resolve(strict=True);old=(r/"asm/host_observation_command.S").read_bytes()
 assert PIN(old)=={"bytes":58970,"sha256":"1680681d89cf816074c1875bd62002aa5271f8f377cb76d3615d152a7bff9e55"}
 before="    cmp rcx, 4\n    ja ja_invoke_bad\n"
 after="    cmp rcx, 6\n    ja ja_invoke_bad\n"
 text=old.decode();assert text.count(before)==1;text=text.replace(before,after,1)
 assert text.replace(after,before,1).encode()==old
 assert "host_observation_system_io_" not in text
 new=text.replace("host_observation_command_","host_observation_system_io_").encode()
 proof={"schema":"hepta.runtime.host-observation-system-io.carrier.v1","source":PIN(new),"predecessor":PIN(old),
  "whole_predecessor_inverse":True,"edit":[before,after],"symbol_prefix":["host_observation_command_","host_observation_system_io_"],
  "author":PIN(Path(__file__).read_bytes()),"production_public_qualified":False}
 return {"asm/host_observation_system_io.S":new,"native/host_observation_system_io_carrier_composition.json":(json.dumps(proof,sort_keys=True,indent=2)+"\n").encode()},proof
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 files,proof=outputs(a.runtime);a.output.mkdir(parents=True,exist_ok=False)
 for n,raw in files.items():dest=a.output/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 print(json.dumps({"source":proof["source"]}))
if __name__=="__main__":main()
