#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal unchanged complete Core reference on the newly bound source tree."""
import hashlib,json,os,sys,time,traceback
from pathlib import Path
from types import ModuleType
ROOT=Path("/home/qq/hia-core-verification-20261206-recovery-2c241863-v1")
R=ROOT/"runtime59f";T=R/"tests/hia_native/public_process_observation"
SUPPORT="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PIN=dict(bytes=3804481,sha256="42af296488be5ad63a00888f161832bf76ca0fd305bf71663abad295ed58151b")
os.umask(0o022);OUT=ROOT/"core-original-driver-v1";OUT.mkdir(mode=0o700)
support=ROOT/"support/status_helpers_native_support.py";raw=support.read_bytes()
assert hashlib.sha256(raw).hexdigest()==SUPPORT
s=ModuleType("fresh_core_original_custody");s.__file__=str(support)
exec(compile(raw,str(support),"exec",dont_inherit=True),s.__dict__)
g=s.Guard();commands=s.Commands(OUT,g);started=time.monotonic()
result=dict(schema="hepta.runtime.core-recovery-complete-original.v1",status="FAIL",behavior_qualified=False)
try:
 assert sys.flags.isolated and sys.dont_write_bytecode
 g.capture(Path(__file__));g.capture(support)
 python=Path(sys.executable).resolve(strict=True);g.capture(python)
 prior=json.loads(g.capture(ROOT/"profile-original-v1/RESULT.json",PIN))
 assert prior["status"]=="PASS" and prior["all_inputs_terminal_reread"] is True
 for name,row in prior["inputs"].items():
  p=Path(name);g.capture(p,dict(bytes=row["bytes"],sha256=row["sha256"]));assert g.files[p]==row,name
 selected=[p for p in prior["packages"]["packages"] if p["name"]=="tokio" and p["version"]=="1.53.3"]
 assert len(selected)==1
 select=Path(selected[0]["manifest_path"]).parent/"src/macros/select.rs"
 g.capture(select,dict(bytes=select.stat().st_size,sha256="a1f6cb8d20a378653f2dda59d7137567b07896d76051c19e471812aab86e5229"))
 source=ROOT/"core-original-source-v2";g.tree(source)
 commands.run("normal-complete-core-original",[python,"-I","-B",source/"build_pool_core_original.py",
  "--profile-builder",T/"build_pool_profile_capability_original.py",
  "--profile-bridge",T/"pool_profile_capability_original_bridge.rs","--tokio-select",select,
  "--runtime",R,"--rust-toolchain","/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu",
  "--source",source,"--support",support,"--output",ROOT/"core-original-v1"],cwd=ROOT,timeout=900)
 report_path=ROOT/"core-original-v1/RESULT.json";raw=g.capture(report_path);r=json.loads(raw)
 assert r["status"]=="PASS" and r["all_inputs_terminal_reread"] is True
 assert r["source_projection"]["complete_core_verification_methods_unchanged"] is True
 for name,row in r["inputs"].items():
  p=Path(name);g.capture(p,dict(bytes=row["bytes"],sha256=row["sha256"]));assert g.files[p]==row,name
 s.write(OUT/"COMMANDS.json",commands.rows);assert json.loads(g.capture(OUT/"COMMANDS.json"))==commands.rows
 g.recheck();result.update(status="PASS",original_report=dict(path=str(report_path),**s.pin(raw)),
  inputs=g.identities(),all_inputs_terminal_reread=True)
except BaseException:
 result["traceback"]=traceback.format_exc();raise
finally:
 result["elapsed_seconds"]=time.monotonic()-started;s.write(OUT/"RESULT.json",result)
 print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)
