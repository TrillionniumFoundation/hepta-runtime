#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the fresh normal Profile oracle and derive the original agent builder."""
import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
from types import ModuleType
ROOT=Path("/home/qq/hia-core-verification-20261206-recovery-2c241863-v1")
A=Path("/home/qq/hia-rewrite-20261205-2c241863-runtime-review")
R=ROOT/"runtime59f"
T=R/"tests/hia_native/public_process_observation"
SUPPORT="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
PIN=dict(bytes=3804481,sha256="42af296488be5ad63a00888f161832bf76ca0fd305bf71663abad295ed58151b")
os.umask(0o022)
OUT=ROOT/"fresh-oracle-consumers-v1";OUT.mkdir(mode=0o700)
support_path=ROOT/"support/status_helpers_native_support.py"
raw=support_path.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
s=ModuleType("recovery_oracle_consumer_custody");s.__file__=str(support_path)
exec(compile(raw,str(support_path),"exec",dont_inherit=True),s.__dict__)
g=s.Guard();commands=s.Commands(OUT,g);started=time.monotonic()
result=dict(schema="hepta.runtime.core-recovery-oracle-consumers.v1",status="FAIL",old_evidence_relabelled=False,public_pool_qualified=False,whole_runtime_qualified=False)
try:
 assert sys.flags.isolated and sys.dont_write_bytecode
 g.capture(Path(__file__));g.capture(support_path)
 python=Path(sys.executable).resolve(strict=True);g.capture(python)
 original_path=ROOT/"profile-original-v1/RESULT.json"
 original=json.loads(g.capture(original_path,PIN))
 assert original["status"]=="PASS" and original["all_inputs_terminal_reread"] is True
 for name,row in original["inputs"].items():
  path=Path(name);g.capture(path,dict(bytes=row["bytes"],sha256=row["sha256"]));assert g.files[path]==row,name
 source=T/"build_pool_agent_images.py";before=g.capture(source)
 assert s.pin(before)==dict(bytes=14034,sha256="949d06969b6f5ea7f2b9deb1f56f68bf3d160e638f592523cf3d3580bdafba63")
 old=b'assert support.pin(original_raw) == dict(bytes=3844853, sha256="90da931ac119c8b4144036f23aadd70cd0276dba45a62e389472d1ea7bbebe5d")'
 new=b'assert support.pin(original_raw) == dict(bytes=3804481, sha256="42af296488be5ad63a00888f161832bf76ca0fd305bf71663abad295ed58151b")'
 assert before.count(old)==1 and new not in before
 after=before.replace(old,new)
 assert after.replace(new,old)==before
 derived=OUT/"build_pool_agent_images_fresh.py";derived.write_bytes(after);g.capture(derived)
 s.write(OUT/"SOURCE_PROJECTION.json",dict(original=dict(path=str(source),**s.pin(before)),
  executed=dict(path=str(derived),**s.pin(after)),edits=[dict(before=old.decode(),after=new.decode())],
  complete_inverse_exact=True,normal_new_oracle=PIN,original_constructor_and_budgets_unchanged=True))
 g.capture(OUT/"SOURCE_PROJECTION.json")
 py=[python,"-I","-B"]
 commands.run("normal-agent-images",py+[derived,"--bundle",T/"pool_agent_snapshot_source_bundle.json",
  "--support",support_path,"--runtime",R,"--hepta",A/"compiler6056-source",
  "--cold",A/"service6056-cold-ai395-v1/cold.json","--original-report",original_path,
  "--output",ROOT/"agent-images-v1"],cwd=ROOT,timeout=1800)
 packages={p["name"]:p for p in original["packages"]["packages"]}
 ring=packages["ring"];getrandom=packages["getrandom"]
 assert ring["version"]=="0.17.14" and getrandom["version"]=="0.2.17"
 deps={k:Path(v["manifest_path"]).resolve(strict=True).parent for k,v in (("ring",ring),("getrandom",getrandom))}
 for dep in deps.values():g.tree(dep)
 layout=ROOT/"startup-source-layout-v1"
 layout_report=json.loads(g.capture(layout/"RESULT.json"))
 assert layout_report["status"]=="PASS" and layout_report["all_inputs_terminal_reread"] and layout_report["all_outputs_terminal_reread"]
 for row in layout_report["copies"]:
  path=Path(row["path"]);data=g.capture(path,dict(bytes=row["bytes"],sha256=row["sha256"]))
  assert g.files[path]["identity"]==row["identity"],path
 commands.run("normal-root-entropy-images",py+[layout/"root-native-source-v1/build_pool_private_root_images.py",
  "--source",layout/"root-native-source-v1","--support",support_path,"--runtime",R,
  "--hepta",A/"compiler6056-source","--cold",A/"service6056-cold-ai395-v1/cold.json",
  "--ring",deps["ring"],"--getrandom",deps["getrandom"],
  "--root-authored",layout/"root-author-v1","--entropy-authored",layout/"entropy-author-v1",
  "--output",ROOT/"root-images-v1"],cwd=ROOT,timeout=1800)
 reports={}
 for label in ("agent-images-v1","root-images-v1"):
  report_path=ROOT/label/"RESULT.json";report_raw=g.capture(report_path);r=json.loads(report_raw)
  assert r["status"]=="PASS" and r["all_inputs_terminal_reread"] is True
  for name,row in r["inputs"].items():
   path=Path(name);g.capture(path,dict(bytes=row["bytes"],sha256=row["sha256"]));assert g.files[path]==row,name
  reports[label]=dict(path=str(report_path),**s.pin(report_raw))
 s.write(OUT/"COMMANDS.json",commands.rows)
 assert json.loads(g.capture(OUT/"COMMANDS.json"))==commands.rows
 g.recheck()
 result.update(status="PASS",reports=reports,inputs=g.identities(),all_inputs_terminal_reread=True)
except BaseException:
 result["traceback"]=traceback.format_exc();raise
finally:
 result["elapsed_seconds"]=time.monotonic()-started;s.write(OUT/"RESULT.json",result)
 print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)
