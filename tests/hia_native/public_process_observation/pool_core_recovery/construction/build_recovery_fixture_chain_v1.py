#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normally rebuild 148 -> 175 -> 177 -> 180 in a new, explicitly bound domain."""
import hashlib,json,os,sys,time,traceback
from pathlib import Path
from types import ModuleType
ROOT=Path("/home/qq/hia-core-verification-20261206-recovery-2c241863-v1")
R=ROOT/"runtime59f";T=R/"tests/hia_native/public_process_observation"
D3=ROOT/"compiler-d3-v2"
SUPPORT="834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
BASELINE=dict(bytes=37731685,sha256="fc4477c45ed23f028b62ac3459b866b38757445b51841e358af1dae5f199df9f")
FRESH={
 "profile-images-v1":dict(bytes=166395,sha256="e157a78fd2b7d766be61a07c39b72371a4cd52695d56f592a6850c02c9332a26"),
 "current-config-v1":dict(bytes=148522,sha256="fc2a2038d4c6791ca146a342204f861d6a483a41abb47742c13e4973cd02eb86"),
 "root-images-v1":dict(bytes=92502,sha256="a65bc65030d20f7a3b4551406aa3cfb7f0c917aee9a172bebcc36a728292796e"),
 "agent-images-v1":dict(bytes=161675,sha256="dae0b33671b9af138c3a1c6d39cc0650395a05d57200b3b516289acd3eb32f8d"),
 "core-images-v1":dict(bytes=112111,sha256="40d0fc3f2510a902006fb093a09d1c26bdd43bbd114cfb63889aeaf303cc3693"),
}
os.umask(0o022);OUT=ROOT/"fixture-chain-v1";OUT.mkdir(mode=0o700)
support_path=ROOT/"support/status_helpers_native_support.py"
raw=support_path.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
s=ModuleType("fresh_fixture_chain_custody");s.__file__=str(support_path)
exec(compile(raw,str(support_path),"exec",dont_inherit=True),s.__dict__)
g=s.Guard();commands=s.Commands(OUT,g);started=time.monotonic();projections={}
result=dict(schema="hepta.runtime.core-recovery-complete-fixture-chain.v1",status="FAIL",
 old_paths_restored=False,old_qualification_relabelled=False,
 metadata_domain_changes_only=True,core_behavior_qualified=False,
 public_pool_qualified=False,whole_runtime_qualified=False,cloud_ci_qualified=False)
def admit(path,expected=None):
 raw=g.capture(path,expected);r=json.loads(raw)
 assert r["status"]=="PASS" and r["all_inputs_terminal_reread"] is True,path
 for name,row in r["inputs"].items():
  p=Path(name);g.capture(p,dict(bytes=row["bytes"],sha256=row["sha256"]));assert g.files[p]==row,name
 return r,s.pin(raw)
def project(label,path,expected,edits):
 before=g.capture(path);assert s.pin(before)["sha256"]==expected
 text=before.decode()
 for old,new in edits:
  assert text.count(old)==1 and old!=new,(label,old)
  text=text.replace(old,new)
 restored=text
 for old,new in reversed(edits):
  assert restored.count(new)==1,(label,new);restored=restored.replace(new,old)
 assert restored.encode()==before
 target=OUT/(label+".py");target.write_text(text);after=g.capture(target)
 proof=dict(original=dict(path=str(path),**s.pin(before)),executed=dict(path=str(target),**s.pin(after)),
  edits=[dict(before=o,after=n) for o,n in edits],whole_inverse_exact=True,
  original_construction_logic_and_inner_timeouts_unchanged=True)
 proof_path=OUT/(label+"-projection.json");s.write(proof_path,proof);g.capture(proof_path)
 projections[label]=proof
 return target
try:
 assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
 g.capture(Path(__file__));g.capture(support_path)
 python=Path(sys.executable).resolve(strict=True);g.capture(python);py=[python,"-I","-B"]
 baseline,baseline_pin=admit(ROOT/"ordinary-public-baseline-v1/BUILD.json",BASELINE)
 assert baseline["runtime_source"]["head"]==["59f3c4988941f2aadac5df055d89855f9c20efb6","c5c16fce2955605d22d2e5b215cb818c3e61277e"]
 assert baseline["runtime_hia_images"]==332 and baseline["physical_images"]==164 and baseline["fresh_members"]==158
 fresh={}
 for name,pin in FRESH.items():fresh[name]=admit(ROOT/name/"RESULT.json",pin)[0]
 query=project("query-fixture-builder",T/"build_pool_installed_query_fixture.py",
  "792fcbf29ad8d7472938295ec97f126c2a993fceffa0ad1762ae67e268e3d83b",
  [("f9d1fb0977017266585b77a24dbd6d96ccdc885a48a1d5a5367981c12650d67f",BASELINE["sha256"])])
 commands.run("normal-original148-fixture",py+[query,"--runtime",R,"--hepta",D3,
  "--baseline",ROOT/"ordinary-public-baseline-v1","--support",support_path,
  "--output",ROOT/"query-fixture-v1"],cwd=ROOT,timeout=7500)
 q,qpin=admit(ROOT/"query-fixture-v1/RESULT.json")
 manifest=Path(q["original_fixture_manifest"]);manifest_raw=g.capture(manifest);mpin=s.pin(manifest_raw)
 assert json.loads(manifest_raw)["physical_images"]==148
 profile=project("profile-fixture-builder",T/"build_pool_profile_installed_fixture.py",
  "4009c206bd40765aa118e142feb0d5c0c088d4ed85398572b1d7e73719f55887",
  [("b595416d05eb82492f9087b4d91091346681922622f0dce49a00766d06d558c4",qpin["sha256"]),
   ("4abbd5e34a5770a8d5018bf8c88734be1e7487ed43acc8d85168828d6b1044fa",mpin["sha256"])])
 commands.run("normal-profile175-fixture",py+[profile,"--prior",ROOT/"query-fixture-v1",
  "--images",ROOT/"profile-images-v1","--current-config",ROOT/"current-config-v1",
  "--hepta",D3,"--source",T,"--support",support_path,"--output",ROOT/"profile-fixture-v1"],cwd=ROOT,timeout=7200)
 p,ppin=admit(ROOT/"profile-fixture-v1/RESULT.json")
 assert p["original_physical_members"]==148 and p["additional_profile_members"]==10 and p["additional_current_config_members"]==17
 root=project("root-fixture-builder",T/"build_pool_private_root_installed_fixture.py",
  "226a3f1ead25cf50f0b5c5724a3da4a75eb682d67a47b944e8129ff7563a730b",
  [("851761cd490468c9a5d7b1b1a5eb3b26c614990a04d92fa228eb19422d05ca3d",ppin["sha256"]),
   ("4abbd5e34a5770a8d5018bf8c88734be1e7487ed43acc8d85168828d6b1044fa",mpin["sha256"])])
 commands.run("normal-root177-fixture",py+[root,"--prior",ROOT/"profile-fixture-v1","--images",ROOT/"root-images-v1",
  "--profile-images",ROOT/"profile-images-v1","--prior-source",T,
  "--source",ROOT/"startup-source-layout-v1/root-native-source-v1","--support",support_path,
  "--hepta",D3,"--output",ROOT/"root-fixture-v1"],cwd=ROOT,timeout=7200)
 r,rpin=admit(ROOT/"root-fixture-v1/RESULT.json")
 assert r["original_physical_members"]==175 and r["additional_private_root_members"]==2
 anchor="    change('import os"
 extra='    change("MANIFEST=\'4abbd5e34a5770a8d5018bf8c88734be1e7487ed43acc8d85168828d6b1044fa\'", "MANIFEST=\''+mpin["sha256"]+'\'")\n'
 core=project("core-fixture-builder",ROOT/"core-fixture-source-v2/build_pool_core_installed_fixture.py",
  "8a5d65d1bee2287a059b0863d6fc17e2a19bff41ad48daf79444eedaae6c1847",
  [("591854426fe16a8cd3f633b2e0a33b47a676be65ee4b0d315fb302f5ed5ee43f",rpin["sha256"]),
   ("ef3c761cfc44e3be6362dbeae0f42532aad7eae3530267ebbaa32a8c2e732f54",FRESH["core-images-v1"]["sha256"]),
   ("2504ca3bb728af25557d686a3793fa930202dbf2bffbfd57a99847c7a9c8dc1b",FRESH["agent-images-v1"]["sha256"]),
   (anchor,extra+anchor)])
 commands.run("normal-core180-fixture",py+[core,"--root-builder",T/"build_pool_private_root_installed_fixture.py",
  "--prior",ROOT/"root-fixture-v1","--images",ROOT/"core-images-v1","--agent-images",ROOT/"agent-images-v1",
  "--profile-images",ROOT/"profile-images-v1","--prior-source",T,"--source",ROOT/"core-fixture-source-v2",
  "--support",support_path,"--hepta",D3,"--output",ROOT/"core-fixture-v1"],cwd=ROOT,timeout=7200)
 c,cpin=admit(ROOT/"core-fixture-v1/RESULT.json")
 assert c["original_physical_members"]==177 and c["additional_core_members"]==3
 assert c["core_table_indices"]==[177,178,179,152,154,155,156,157]
 assert len(c["pack"]["image_sources"])==180 and c["all_original_images_whole_bytes_preserved"] is True
 s.write(OUT/"COMMANDS.json",commands.rows);assert json.loads(g.capture(OUT/"COMMANDS.json"))==commands.rows
 g.recheck()
 result.update(status="PASS",projections=projections,predecessors=dict(baseline=baseline_pin,query=qpin,profile=ppin,root=rpin,core=cpin),
  original_manifest=dict(path=str(manifest),**mpin),executable=c["executable"],executable_identity=c["executable_identity"],
  physical_images=180,all_inputs_terminal_reread=True,inputs=g.identities())
except BaseException:
 result["traceback"]=traceback.format_exc();raise
finally:
 result["elapsed_seconds"]=time.monotonic()-started;s.write(OUT/"RESULT.json",result)
 print(json.dumps(dict(status=result["status"],elapsed=result["elapsed_seconds"])),flush=True)
