#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally assemble the complete fixed-child helper carrier with no ELF relocations."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,re,subprocess
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 path=r/"authoring/host_inspection/author_python_helper_carrier.py";sp=importlib.util.spec_from_file_location("normal_python_helper_carrier_author",path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);files,proof=m.outputs(r)
 for name,raw in files.items():assert(r/name).read_bytes()==raw,name
 obj=out/"host-python-helper.o";lib=out/"host-python-helper.so";commands=[]
 for argv in[["as","--64","-o",str(obj),str(r/"asm/host_python_helper_pump.S")],["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)]]:
  q=subprocess.run(argv,capture_output=True);commands.append({"argv":argv,"returncode":q.returncode});assert q.returncode==0,q.stderr.decode()
 dynamic=subprocess.check_output(["readelf","-W","-d",str(lib)]);relocations=subprocess.check_output(["readelf","-W","-r",str(lib)]);assert b"(NEEDED)"not in dynamic and not re.search(rb"\bR_X86_64_",relocations)
 (out/"dynamic.txt").write_bytes(dynamic);(out/"relocations.txt").write_bytes(relocations)
 report={"schema":"hepta.runtime.host-python-helper.carrier-build.v1","passed":True,"source":proof["source"],"library":str(lib),"library_pin":pin(lib.read_bytes()),"whole_predecessor_inverse_exact":True,"normal_complete_outputs_identical":True,"runtime_library_dependencies":[],"relocations":False,"commands":commands,"whole_public_Host_qualified":False}
 (out/"BUILD.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
