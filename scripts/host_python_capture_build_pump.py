#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Regenerate and assemble the complete Python-capture carrier without dynamic dependencies."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,re,subprocess
def pin(b):return {"bytes":len(b),"sha256":sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--retained-test-aliases",action="store_true");a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 path=r/"authoring/host_inspection/author_python_capture_carrier.py";sp=importlib.util.spec_from_file_location("normal_python_capture_carrier_author",path);author=importlib.util.module_from_spec(sp);sp.loader.exec_module(author);files,meta=author.outputs(r)
 for name,data in files.items():assert(r/name).read_bytes()==data
 source=files["asm/host_python_capture_pump.S"];path=r/"asm/host_python_capture_pump.S";aliases=""
 if a.retained_test_aliases:
  for suffix in["create","invoke","output","release","destroy"]:
   for public,actual in[("host_service_collector_","host_service_timed_collector_"),("host_observation_command_","host_service_timed_retained_base_"),("jobs_audit_","host_service_timed_retained_base_")]:
    assert(actual+suffix+":").encode()in source
    assert(public+suffix+":").encode()not in source
    aliases+=".global "+public+suffix+"\n.set "+public+suffix+","+actual+suffix+"\n"
  aliases+=".global host_observation_command_borrow\n.set host_observation_command_borrow,host_service_timed_retained_base_borrow\n"
  path=out/"qualification-symbol-aliases.S";path.write_bytes(source+b"\n.section .text\n"+aliases.encode());assert path.read_bytes()[:len(source)]==source
 obj=out/"host-python-capture.o";library=out/"host-python-capture.so";commands=[]
 for argv in[["as","--64","-o",str(obj),str(path)],["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(library),str(obj)]]:
  result=subprocess.run(argv,capture_output=True);commands.append({"argv":argv,"returncode":result.returncode});assert result.returncode==0,result.stderr.decode()
 dynamic=subprocess.check_output(["readelf","-W","-d",str(library)]);relocations=subprocess.check_output(["readelf","-W","-r",str(library)]);assert b"(NEEDED)"not in dynamic and not re.search(rb"\bR_X86_64_",relocations)
 (out/"dynamic.txt").write_bytes(dynamic);(out/"relocations.txt").write_bytes(relocations)
 report={"schema":"hepta.runtime.host-python-capture.carrier-build.v1","normal_author_complete_outputs_identical":True,"whole_predecessor_inverse_exact":meta["whole_predecessor_inverse_exact"],"source":pin(source),"library":str(library),"library_pin":pin(library.read_bytes()),"relocations":False,"runtime_library_dependencies":[],"qualification_only_symbol_aliases":aliases,"commands":commands,"public_host_qualified":False}
 (out/"BUILD.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({"library":str(library),"pin":report["library_pin"]}),flush=True)
if __name__=="__main__":main()
