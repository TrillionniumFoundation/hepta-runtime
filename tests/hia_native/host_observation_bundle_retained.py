#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay every retained audit filesystem/kernel profile through the observation successor boundary."""
from pathlib import Path
import argparse,hashlib,json,subprocess,sys
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","baseline-report","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 qualifier=r/"tests/hia_native/jobs_audit_event/qualify_append.py"
 assert pin(qualifier.read_bytes())=={"bytes":19762,"sha256":"126ca18a99990b903697dd33b83ec843ffdefe569b90c2d5ef7a8061b31d0605"}
 baseline=json.loads(a.baseline_report.read_bytes());assert baseline["passed"] and baseline["cases"]==33
 ref=Path(baseline["reference"]["path"]);assert pin(ref.read_bytes())["sha256"]==baseline["reference"]["sha256"]
 modules=baseline["modules"]
 for row in modules:
  path=Path(row["manifest"]);raw=path.read_bytes();assert pin(raw)["sha256"]==row["manifest_sha256"]
  assert json.loads(raw)["image_sha256"]==row["image_sha256"]
 manifests=out/"retained-five-modules.json";manifests.write_text(json.dumps(modules,sort_keys=True,indent=2)+"\n")
 original=(r/"asm/host_observation_bundle.S").read_bytes()
 aliases="\n.section .text\n"
 for name in ("create","invoke","output","release","destroy"):
  aliases+=".global jobs_audit_"+name+"\n.set jobs_audit_"+name+",host_observation_bundle_base_"+name+"\n"
 assembly=out/"retained-symbol-carrier.S";assembly.write_bytes(original+aliases.encode())
 assert assembly.read_bytes()[:-len(aliases)]==original
 obj=out/"retained-symbol-carrier.o";lib=out/"retained-symbol-carrier.so"
 subprocess.run(["as","--64","-o",str(obj),str(assembly)],check=True)
 subprocess.run(["ld","-shared","-Bsymbolic","--no-undefined","--fatal-warnings","--build-id=none","-z","noexecstack","-o",str(lib),str(obj)],check=True)
 (out/"BUILD.json").write_text(json.dumps({"test_only_effect_probes":False,"library_pin":pin(lib.read_bytes()),
  "qualification_only_symbol_aliases":aliases,"whole_successor_boundary_unchanged":pin(original)},sort_keys=True,indent=2)+"\n")
 rows=[]
 for profile in ("ordinary","deny-inotify","deny-fdatasync","deny-fsync","deny-audit-write"):
  dest=out/profile
  cmd=[sys.executable,"-B",str(qualifier),"--library",str(lib),"--manifests",str(manifests),"--reference",str(ref),"--output",str(dest),"--kernel-profile",profile,"--trace-mode","strace"]
  with (out/(profile+".stdout")).open("xb") as stdout,(out/(profile+".stderr")).open("xb") as stderr:
   process=subprocess.run(cmd,stdout=stdout,stderr=stderr)
  assert process.returncode==0,(profile,process.returncode)
  report=json.loads((dest/"qualification.json").read_bytes());assert report["passed"] and report["cases"]==33
  rows.append({"profile":profile,"report":str(dest/"qualification.json"),"pin":pin((dest/"qualification.json").read_bytes())})
  print("RETAINED",profile,33,flush=True)
 assert (r/"asm/host_observation_bundle.S").read_bytes()==original
 result={"status":"PASS","original_cases_per_profile":33,"kernel_profiles":5,"complete_original_tests_unchanged":True,
  "qualifier":pin(qualifier.read_bytes()),"new_boundary":pin(original),"qualification_symbol_aliases_only":True,"reports":rows,
  "subprocess_commands_qualified":False,"hardware_network_public_qualified":False}
 (out/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
if __name__=="__main__":main()
