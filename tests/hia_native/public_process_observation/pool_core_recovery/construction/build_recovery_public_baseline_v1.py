#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fresh normal full public predecessor in a new recovery directory."""
import argparse,hashlib,json,os,shutil,sys,time,traceback
from pathlib import Path
from types import ModuleType

SUPPORT="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
INVENTORY="792fcbf29ad8d7472938295ec97f126c2a993fceffa0ad1762ae67e268e3d83b"
PINS={
"scripts/hia_native_build.py":"839a1eb7aed16df369a4ae80291680b2754c6794dac3c3029027a5df4f4e8f3f",
"scripts/public_nine_build.py":"09215d3d09f151f5161cc4aa3cb00b367c8dd0c950dd5c8f13e310d087297987",
"scripts/public_hia_service_build.py":"f89a8688a935dee3376a5e23494d8b79b7af48574b3340b78d202e5baaf162e2",
"runtime_support/bellman_port/worker-source/tests/hia_native/blocking_worker/worker_build.py":"c0673894119c3a526aefe29a44a68053e5cdea4b3097a9c081f9f4f6cab76284",
"runtime_support/bellman_port/recipe/build_capability.py":"c6cd7d4cfe45c5d11338a90e460f7a01c62ade99471648f406a3c0fbb9fc3254",
}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","hepta","service-hepta","cold","support","output"):p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args()
 for k,v in vars(a).items():setattr(a,k,v.absolute() if k=="output" else v.resolve(strict=True))
 a.output.mkdir(mode=0o700);os.umask(0o022)
 tmp=a.output/"tmp";tmp.mkdir(mode=0o700);os.environ["TMPDIR"]=str(tmp)
 raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
 s=ModuleType("core_recovery_baseline_custody");s.__file__=str(a.support)
 exec(compile(raw,str(a.support),"exec",dont_inherit=True),s.__dict__)
 g=s.Guard();commands=s.Commands(a.output,g);started=time.monotonic()
 result=dict(schema="hepta.runtime.core-recovery-normal-public-predecessor.v1",status="FAIL",
  old_paths_restored=False,ordinary_public_graph_only=True,core_behavior_qualified=False,
  public_pool_qualified=False,whole_runtime_qualified=False,cloud_ci_qualified=False)
 try:
  assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
  g.capture(Path(__file__));g.capture(a.support)
  python=Path(sys.executable).resolve(strict=True);g.capture(python)
  inventory_path=a.runtime/"tests/hia_native/public_process_observation/build_pool_installed_query_fixture.py"
  raw=g.capture(inventory_path);assert s.pin(raw)["sha256"]==INVENTORY
  inventory=s.module("core_recovery_original_inventory",inventory_path,raw)
  for name,digest in PINS.items():assert s.pin(g.capture(a.runtime/name))["sha256"]==digest,name
  for tool in ("git","as","ld","objcopy","nm","readelf"):
   commands.run("tool-"+tool,[Path(shutil.which(tool)).resolve(strict=True),"--version"],timeout=30)
  runtime=inventory.tracked(a.runtime,g,commands,"runtime")
  d3=inventory.tracked(a.hepta,g,commands,"compiler-d3")
  service=inventory.tracked(a.service_hepta,g,commands,"compiler-service")
  assert runtime["head"]==["59f3c4988941f2aadac5df055d89855f9c20efb6","c5c16fce2955605d22d2e5b215cb818c3e61277e"]
  assert d3["head"]==["d3e2c90173cf733e42b299d0c4274df4b593a12f","8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49"]
  assert service["head"][0]=="6056b159a3a9201017976f9f2d6b37910c72ac51"
  cold=g.capture(a.cold)
  assert s.pin(cold)==dict(bytes=261808,sha256="a75f1b0061902932d8df003236b2375b19137f342d5440612eb3614401c754fd")
  py=[python,"-I","-S","-B"];package=a.runtime/"runtime_support/bellman_port"
  commands.run("normal-d3-bootstrap",py+[a.runtime/"scripts/hia_native_build.py","--hepta",a.hepta,"--build-root",a.output/"bootstrap-build"],cwd=a.runtime,timeout=7200)
  commands.run("normal-worker-build",py+[package/"worker-source/tests/hia_native/blocking_worker/worker_build.py",
   "--source-root",package/"worker-source","--hepta",a.hepta,"--capture",a.output/"worker",
   "--source-pins-sha256","6b5983d351b380b53f5838dc7ca8adac523d6c95ac12df51c3f975faf60d53c2",
   "--bootstrap-cache",a.output/"bootstrap-build/bootstrap"],cwd=a.runtime,timeout=7200)
  commands.run("normal-port-build",py+[package/"recipe/build_capability.py","--package",package,
   "--hepta",a.hepta,"--worker-build",a.output/"worker","--output",a.output/"port",
   "--package-sha256","2563acb466285cc6d9fbf3f91508b1ea0785904230263bcdea5866c30f801bb1"],cwd=a.runtime,timeout=7200)
  commands.run("normal-full-public-build",py+[a.runtime/"scripts/public_nine_build.py","--hepta",a.hepta,
   "--service-hepta",a.service_hepta,"--service-cold",a.cold,"--build",a.output/"build",
   "--name","public-task-batch-extract","--bellman-port-build",a.output/"port/build-v3",
   "--bellman-port-package",package,"--bellman-worker-build",a.output/"worker"],cwd=a.runtime,timeout=7200)
  manifest=a.output/"build/public-task-batch-extract/manifest.json"
  raw=g.capture(manifest);m=json.loads(raw);assert m["status"]=="PASS"
  assert m["physical_images"]==164 and m["runtime_hia_images"]==332 and len(m["members"])==158
  assert all(x["fresh_compile"] is True for x in m["members"])
  elf=manifest.parent/m["elf"];data=g.capture(elf);assert s.pin(data)==dict(bytes=m["elf_bytes"],sha256=m["elf_sha256"])
  products={name:inventory.graph(a.output/name,g) for name in ("bootstrap-build","worker","port","build")}
  assert inventory.tracked(a.runtime,g,commands,"runtime-terminal")==runtime
  assert inventory.tracked(a.hepta,g,commands,"compiler-d3-terminal")==d3
  assert inventory.tracked(a.service_hepta,g,commands,"compiler-service-terminal")==service
  for name,rows in products.items():assert inventory.graph(a.output/name,g)==rows,name
  s.write(a.output/"COMMANDS.json",commands.rows)
  assert json.loads(g.capture(a.output/"COMMANDS.json"))==commands.rows
  g.recheck()
  result.update(status="PASS",manifest=str(manifest),manifest_sha256=s.pin(raw)["sha256"],
   elf=str(elf),elf_sha256=s.pin(data)["sha256"],elf_bytes=len(data),
   runtime_source=runtime,compiler_source=d3,service_compiler_source=service,
   runtime_hia_images=332,physical_images=164,fresh_members=158,
   product_trees=products,inputs=g.identities(),all_inputs_terminal_reread=True)
 except BaseException:
  result["traceback"]=traceback.format_exc();raise
 finally:
  result["elapsed_seconds"]=time.monotonic()-started
  s.write(a.output/"BUILD.json",result)
  print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)
if __name__=="__main__":
 sys.dont_write_bytecode=True
 main()
