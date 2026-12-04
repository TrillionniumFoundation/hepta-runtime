#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive and compile the complete NativeJobs configuration source successor."""
from pathlib import Path
import argparse,hashlib,json,os,re,stat,subprocess,sys,time
SHA=lambda b:hashlib.sha256(b).hexdigest()
KINDS=("json","validation","identity","rea_profiles_value")
def checked(root,source):
 path=root/source
 if Path(source).is_absolute() or ".." in Path(source).parts or path.resolve()!=path.absolute() or not stat.S_ISREG(path.lstat().st_mode):
  raise ValueError("configuration source escaped root: "+source)
 raw=path.read_bytes();return {"bytes":len(raw),"sha256":SHA(raw)}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","hepta","output"]:p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--native-build",type=Path)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute()
 out.mkdir(parents=True,exist_ok=False);os.umask(0o022);started=time.monotonic()
 binding_path=root/"authoring/process_owner/config_sources.json"
 binding=json.loads(binding_path.read_bytes())
 if binding["schema"]!="hepta.runtime.native-jobs-config-source-closure.v1":raise ValueError("source closure schema differs")
 before={name:checked(root,name) for name in binding["sources"]}
 if before!=binding["sources"]:raise ValueError("complete configuration source closure differs")
 derived=out/"derived"
 subprocess.run([sys.executable,str(root/"authoring/process_owner/config_author.py"),"--runtime",str(root),"--hepta",str(a.hepta),"--output",str(derived)],check=True)
 for kind in KINDS:
  for suffix in [".hepta","_composition.json"]:
   name="process_config_"+kind+suffix
   if (derived/name).read_bytes()!=(root/"native"/name).read_bytes():raise ValueError("normal author differs: "+name)
 sys.path.insert(0,str(root/"scripts"));from hia_native_build import NativeBuild
 native=NativeBuild(a.hepta,a.native_build or out/"native");native.bootstrap()
 if native.identity["commit"]!="d3e2c90173cf733e42b299d0c4274df4b593a12f":raise ValueError("original compiler commit differs")
 if native.compiler_sha256!="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0":raise ValueError("original qualified compiler image differs")
 prefix=re.sub("[^A-Za-z0-9_-]","-",out.name)[:60]
 members={}
 for kind in KINDS:
  source=root/"native"/("process_config_"+kind+".hepta")
  manifest=native.compile(prefix+"-"+kind.replace("_","-"),source,standalone=None,buffer_profile="history.v1")
  meta=json.loads(manifest.read_bytes());image=manifest.parent/meta["image"]
  members[kind]={"source":str(source),"source_sha256":SHA(source.read_bytes()),"manifest":str(manifest),"manifest_sha256":SHA(manifest.read_bytes()),"image":str(image),"image_sha256":SHA(image.read_bytes())}
 native._recheck()
 if {name:checked(root,name) for name in before}!=before:raise ValueError("physical source changed during build")
 result={"schema":"hepta.runtime.native-jobs-config-build.v1","status":"PASS","members":members,"source_closure":binding,"source_closure_sha256":SHA(binding_path.read_bytes()),
  "whole_normal_derivation_equal":True,"compiler_commit":native.identity["commit"],"compiler_sha256":native.compiler_sha256,
  "host_old_physical_fields":list(range(1,20)),"native_jobs_physical_field":20,
  "full_current_config_observer_required":True,"public_runtime_installation_qualified":False,
  "produced_images_require_python":False,"produced_images_require_rust":False,"elapsed_seconds":time.monotonic()-started}
 (out/"result.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 print(json.dumps({"status":"PASS","members":list(members),"elapsed_seconds":result["elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
