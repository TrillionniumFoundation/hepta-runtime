#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reconstruct and compile the certificate's complete native component without source writes."""
import argparse,hashlib,json,os,pathlib,stat,subprocess,sys
sys.dont_write_bytecode=True
HERE=pathlib.Path(__file__).resolve().parent
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
B3="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
PRIOR="tests/hia_native/bellman_call_ci/worker-source/native/"
MODULES={
"pool":("continuation-certificate-pool-v1",PRIOR+"blocking_worker_pool.hepta","standard"),
"core":("continuation-certificate-core-v5","native/continuation_certificate_core.hepta","batch-plan.v1"),
"params":("continuation-certificate-params-v4","native/continuation_certificate_params.hepta","batch-plan.v1"),
"arithmetic":("continuation-certificate-arithmetic-v2","native/continuation_certificate_arithmetic.hepta","standard"),
"elapsed":("continuation-certificate-elapsed-v1",PRIOR+"bellman_elapsed.hepta","standard"),
"caller":("certificate-private-caller-v1","native/continuation_certificate_private_caller.hepta","batch-plan.v1"),
"public_params":("continuation-certificate-public-params-v1","native/continuation_certificate_public_params.hepta","batch-plan.v1"),
"public_diagnostic":("continuation-certificate-public-diagnostic-v1","native/continuation_certificate_public_diagnostic.hepta","batch-plan.v1"),
"slot100":("certificate-public-gateway-v2","native/continuation_certificate_public_gateway.hepta","batch-plan.v1"),
"slot104":("certificate-public-params-callable-v1","native/continuation_certificate_public_params_callable.hepta","batch-plan.v1"),
"slot105":("certificate-public-diagnostic-callable-v1","native/continuation_certificate_public_diagnostic_callable.hepta","batch-plan.v1"),
"value":("certificate-public-value-v1","native/serde_json_span.hepta","history.v1")}
AUTHORS=("author.py","author_params.py","author_core.py","author_public_params.py","author_private_caller.py","author_public_gateway.py")
def sha(b):return hashlib.sha256(b).hexdigest()
def encode(x):return (json.dumps(x,sort_keys=True,indent=2)+"\n").encode()
def capture(root):
 p=subprocess.run(["git","-C",str(root),"ls-files","-z"],capture_output=True,check=False)
 if p.returncode==0:
  paths={root/os.fsdecode(x) for x in p.stdout.split(b"\0") if x}
 else:
  paths={x for x in root.rglob("*") if x.is_file() and ".git" not in x.relative_to(root).parts}
 paths.update((root/"authoring/continuation_certificate").rglob("*"))
 paths.update((root/"native").glob("continuation_certificate_*"))
 paths.update((root/"tests/hia_native").glob("continuation_certificate_*.py"))
 paths.add(root/"scripts/runtime_mcp_certificate_bridge.S")
 result={}
 for path in sorted(paths):
  if not path.is_file():continue
  before=path.stat();raw=path.read_bytes();after=path.stat()
  custody=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
  assert custody(before)==custody(after),path
  result[path.relative_to(root).as_posix()]={"bytes":len(raw),"sha256":sha(raw),"mode":stat.S_IMODE(before.st_mode),"device":before.st_dev,"inode":before.st_ino,"mtime_ns":before.st_mtime_ns}
 return result
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","hepta","build","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);h=a.hepta.resolve(strict=True);build=a.build.absolute();out=a.output.absolute()
 assert not out.is_relative_to(r) and not build.is_relative_to(r),"build outputs must be outside frozen source"
 out.mkdir(parents=True,exist_ok=False);before=capture(r)
 env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1")
 def run(label,args):
  with (out/(label+".stdout")).open("wb") as stdout,(out/(label+".stderr")).open("wb") as stderr:
   result=subprocess.run(args,cwd=r,env=env,stdout=stdout,stderr=stderr)
  assert result.returncode==0,(label,(out/(label+".stderr")).read_text()[-12000:])
  print(label,"PASS",flush=True)
 generated=out/"reconstructed/native";generated.mkdir(parents=True)
 for name in AUTHORS:
  run(name,[sys.executable,str(HERE/name),"--runtime",str(r),"--hepta",str(h),"--output",str(generated)])
 reconstructed={}
 for path in sorted(generated.glob("*.hepta")):
  raw=path.read_bytes();assert raw==(r/"native"/path.name).read_bytes(),path.name
  reconstructed[path.name]={"bytes":len(raw),"sha256":sha(raw)}
 sys.path.insert(0,str(r/"scripts"))
 from hia_native_build import NativeBuild
 builder=NativeBuild(h,build);modules={}
 for role,(name,source,profile) in MODULES.items():
  manifest=build/"modules"/name/"manifest.json"
  if not manifest.exists():manifest=builder.compile(name,r/source,standalone=None,buffer_profile=profile)
  metadata=json.loads(manifest.read_bytes());raw=(manifest.parent/metadata["image"]).read_bytes()
  assert metadata["compiler_commit"]==COMPILER and metadata["compiler_sha256"]==B3
  assert metadata.get("buffer_profile","standard")==profile
  assert metadata["source_sha256"]==sha((r/source).read_bytes())
  assert (manifest.parent/metadata["source"]).read_bytes()==(r/source).read_bytes()
  assert metadata["image_sha256"]==sha(raw)
  modules[role]={"manifest":str(manifest),"manifest_sha256":sha(manifest.read_bytes()),"source":source,"source_sha256":metadata["source_sha256"],"image_sha256":sha(raw),"buffer_profile":profile}
 mechanical=out/"mechanical-native";mechanical.mkdir()
 run("worker",[sys.executable,str(HERE/"author_worker.py"),"--runtime",str(r),"--hepta",str(h),"--build",str(build),"--output",str(out/"worker"),"--source-output",str(mechanical)])
 run("port",[sys.executable,str(HERE/"author_port.py"),"--runtime",str(r),"--hepta",str(h),"--build",str(build),"--worker",str(out/"worker"),"--output",str(out/"port"),"--source-output",str(mechanical)])
 for path in mechanical.glob("*.hepta"):
  assert path.read_bytes()==(r/"native"/path.name).read_bytes(),path.name
 for name in ("worker","port"):
  meta=json.loads((out/name/"component.json").read_bytes());expected=json.loads((r/"native"/("continuation_certificate_"+name+"_component.json")).read_bytes())
  assert meta["executable_sha256"]==expected["executable_sha256"]==sha((out/name/("certificate-"+name+".elf")).read_bytes())
 assert capture(r)==before,"source bytes or physical custody changed during build"
 receipt={"schema":"hepta.runtime.continuation-certificate-native-build.v1","status":"ACTUAL_HIA_CERTIFICATE_BUILD_PASS",
   "compiler_commit":COMPILER,"compiler_b3_sha256":B3,"compiler_identity":builder.identity,"modules":modules,
   "reconstructed_sources":reconstructed,"source_capture":before,
   "worker":json.loads((out/"worker/component.json").read_bytes())["executable_sha256"],
   "port":json.loads((out/"port/component.json").read_bytes())["executable_sha256"],
   "runtime_python_required":False,"runtime_rust_required":False,"public_stdio_qualified":False}
 (out/"build.receipt.json").write_bytes(encode(receipt));print(json.dumps({k:receipt[k] for k in ("status","worker","port","public_stdio_qualified")}),flush=True)
if __name__=="__main__":main()
