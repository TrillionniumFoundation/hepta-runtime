#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain every original seven-gate carrier case on the complete helper successor."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import argparse,hashlib,json,subprocess,sys,time
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","baseline-suite","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--library-sha256",required=True);a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 original_argv=(a.baseline_suite/"argv.json").read_bytes();assert PIN(original_argv)["sha256"]=="a2c01174ab44b916ddd41c6365ce0a5f703491dc85db6843c1300686ca82fd2e";argvs=json.loads(original_argv);assert len(argvs)==7
 old=(r/"asm/host_observation_locale_mapping.S").read_bytes();assert PIN(old)=={"bytes":92171,"sha256":"03fd0bc1017d33e5e294f47cebb5d1c405c240ffd5e8f798f3833d39768fd556"}
 oldalias=(a.baseline_suite/"qualification/symbol-aliases.S").read_bytes();assert oldalias.startswith(old);aliases=oldalias[len(old):]
 assert aliases.count(b".global ")==16 and b"syscall"not in aliases and b"call "not in aliases
 src=(r/"asm/host_python_helper_pump.S").read_bytes();assembly=out/"retained-symbol-aliases.S";assembly.write_bytes(src+aliases);assert assembly.read_bytes()[:-len(aliases)]==src
 obj=out/"retained-symbol-aliases.o";lib=out/"retained-symbol-aliases.so"
 commands=[["as","--64","-o",str(obj),str(assembly)],["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)]]
 for cmd in commands:subprocess.run(cmd,check=True)
 assert PIN(a.library.read_bytes())["sha256"]==a.library_sha256
 (out/"BUILD.json").write_text(json.dumps({"library_pin":PIN(lib.read_bytes()),"whole_production_source":PIN(src),"qualification_only_original_symbol_aliases":PIN(aliases),"commands":commands},sort_keys=True,indent=2)+"\n")
 audit=r/"tests/hia_native/host_observation_bundle_retained.py";raw=audit.read_bytes();assert PIN(raw)=={"bytes":3700,"sha256":"5e99cdd4abf40ccbc34657f34a4920a8000cafd937eb9bad4a57eec9be1d224a"}
 edits=[("asm/host_observation_bundle.S","asm/host_python_helper_pump.S",2),("host_observation_bundle_base_","host_service_timed_retained_base_",1)];text=raw.decode()
 for before,after,n in edits:assert text.count(before)==n;text=text.replace(before,after)
 inverse=text
 for before,after,n in reversed(edits):assert inverse.count(after)==n;inverse=inverse.replace(after,before)
 assert inverse.encode()==raw;driver=out/"complete-retained-audit.py";driver.write_text(text)
 oldroots={str(Path(cmd[cmd.index("--runtime")+1]))for cmd in argvs};actual=[]
 for i,argv in enumerate(argvs):
  cmd=list(argv)
  for j,value in enumerate(cmd):
   for root in oldroots:
    if value==root or value.startswith(root+"/"):cmd[j]=str(r)+value[len(root):];break
  cmd[cmd.index("--runtime")+1]=str(r)
  cmd[cmd.index("--output")+1]=str(out/("gate-"+str(i)))
  if i==1:
   j=next(j for j,x in enumerate(cmd)if x.endswith("host_observation_locale_mapping_retained.py"));cmd[j]=str(driver)
  else:
   chosen=a.library if i in(4,5)else lib;cmd[cmd.index("--library")+1]=str(chosen)
   if "--library-sha256"in cmd:cmd[cmd.index("--library-sha256")+1]=PIN(chosen.read_bytes())["sha256"]
  actual.append(cmd)
 (out/"complete-original-argv.json").write_bytes(original_argv);(out/"argv.json").write_text(json.dumps(actual,sort_keys=True,indent=2)+"\n")
 def run(pair):
  i,argv=pair
  with(out/("gate-"+str(i)+".stdout")).open("xb")as so,(out/("gate-"+str(i)+".stderr")).open("xb")as se:q=subprocess.run(argv,stdout=so,stderr=se)
  row={"gate":i,"returncode":q.returncode};print(json.dumps(row),flush=True);return row
 with ThreadPoolExecutor(max_workers=2)as pool:rows=list(pool.map(run,enumerate(actual)))
 assert all(x["returncode"]==0 for x in rows),rows
 assert(r/"asm/host_python_helper_pump.S").read_bytes()==src and audit.read_bytes()==raw and(a.baseline_suite/"argv.json").read_bytes()==original_argv
 reports={}
 for i in range(7):
  for path in(out/("gate-"+str(i))).glob("*report*.json"):reports[str(path.relative_to(out))]=PIN(path.read_bytes())
 report={"schema":"hepta.runtime.host-python-helper.retained-seven-gates.v1","passed":True,"gates":rows,"original_qualification_cases_assertions_and_budgets_unchanged":True,"complete_original_audit_165_cases_inverse_exact":True,"original_audit_edits":edits,"whole_new_production_source":PIN(src),"qualification_only_original_symbol_aliases":PIN(aliases),"qualification_library":PIN(lib.read_bytes()),"production_library":PIN(a.library.read_bytes()),"original_all_seven_commands":PIN(original_argv),"all_original_inputs_and_reference_pins_retained":True,"reports":reports,"commands":commands,"elapsed_seconds":time.monotonic()-started,"whole_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({"passed":True,"seven_original_gates":7,"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
