#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the qualification-only C oracle from complete pinned primary source files."""
from pathlib import Path
import argparse,hashlib,json,subprocess
HERE=Path(__file__).resolve().parent
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def build(sources,output):
 out=output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=json.loads((HERE/"host_python_capture_fd_reference.json").read_bytes())
 template=(HERE/"host_python_capture_fd_reference.c.in").read_bytes()
 assert pin(template)==spec["template"]
 loaded={}
 for name,row in spec["sources"].items():
  raw=(sources/name).read_bytes();assert pin(raw)==row,(name,"complete original source pin");loaded[name]=raw
 raw=template
 for row in spec["insertions"]:
  source=loaded[row["source"]];body=source[row["start"]:row["end"]]
  assert pin(body)==row["pin"]
  marker=row["marker"].encode();assert raw.count(marker)==1
  raw=raw.replace(marker,body,1)
 assert pin(raw)==spec["complete_reference"]
 path=out/"reference.c";path.write_bytes(raw);lib=out/"reference.so"
 argv=["gcc","-shared","-fPIC","-O2","-fno-strict-overflow","-Wl,-Bsymbolic",str(path),"-o",str(lib)]
 q=subprocess.run(argv,capture_output=True);(out/"compiler.stdout").write_bytes(q.stdout);(out/"compiler.stderr").write_bytes(q.stderr);assert q.returncode==0
 report={"schema":"hepta.runtime.host-python-capture.original-C-reference-build.v1","passed":True,"all_complete_primary_source_pins_equal":True,"all_thirteen_original_C_bodies_struct_and_actual_Py_MIN_macro_byte_identical":True,"original_functions":spec["original_functions"],"sources":spec["sources"],"reference":pin(raw),"library":pin(lib.read_bytes()),"command":argv,"qualification_only":True,"production_uses_this_library":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");return report
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--sources",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();print(json.dumps(build(a.sources,a.output),sort_keys=True),flush=True)
if __name__=="__main__":main()
