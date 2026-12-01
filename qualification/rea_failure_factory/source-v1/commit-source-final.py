# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Commit exact factory sources and complete raw preflight records without altering raw PTY bytes."""
from pathlib import Path
import hashlib,json,os,stat,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
P=S/"qualification/rea_failure_factory/source-v1";Q=B/"qualification/rea-failure-factory-source-commit-v3"
os.umask(0o077);Q.mkdir(mode=0o700,exist_ok=False);(Q/"driver.py").write_bytes(Path(__file__).read_bytes())
def sha(b):return hashlib.sha256(b).hexdigest()
def identity(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1
 b=p.read_bytes();assert len(b)==st.st_size and identity(p.lstat())==identity(st)
 return b,{"bytes":len(b),"sha256":sha(b),"mode":stat.S_IMODE(st.st_mode),"identity":identity(st)}
def write(p,b):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:f.write(b)
 assert p.read_bytes()==b
def save(p,v):write(p,(json.dumps(v,sort_keys=True,indent=2)+"\n").encode())
def git(*a):return subprocess.check_output(["git","--no-pager",*a],cwd=S)
def selected():
 names=["native/rea_failure_factory.hepta","native/rea_failure_factory_abi.md","native/rea_failure_factory_composition.json",
 "scripts/author_rea_failure_factory.py","scripts/rea_failure_factory_cases.py","scripts/rea_failure_factory_literals.json","scripts/rea_failure_factory_source.py.txt"]
 for root in(S/"authoring/rea_failure_factory_v1",P):
  names.extend(p.relative_to(S).as_posix()for p in sorted(root.rglob("*"))if p.is_file()and not p.name.startswith(".hepta-lock-"))
 return sorted(set(names))
started=time.monotonic();result={}
try:
 head=git("rev-parse","HEAD").decode().strip();assert head=="79ba11713c9080d6a1000c26b00a0efa20ac7ccd"
 assert not git("diff","--name-only")
 names=selected();assert sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)==names
 first={n:capture(S/n)[1]for n in names}
 for n in names:assert git("show",":"+n)==(S/n).read_bytes()
 check=subprocess.run(["git","--no-pager","-c","color.ui=false","diff","--cached","--check"],cwd=S,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 assert check.returncode==2
 diagnostic=check.stdout.decode();warnings=[line for line in diagnostic.splitlines()if "trailing whitespace."in line]
 prefix="qualification/rea_failure_factory/source-v1/commit-preflight-failure-v1/pty-output.log:"
 assert warnings and all(line.startswith(prefix)for line in warnings)
 assert check.stderr==b""
 write(Q/"raw-pty-whitespace.stdout",check.stdout);write(Q/"raw-pty-whitespace.stderr",check.stderr)
 source_names=[n for n in names if not n.startswith("qualification/")]
 source_check=subprocess.run(["git","--no-pager","diff","--cached","--check","--",*source_names],cwd=S,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 assert source_check.returncode==0
 write(Q/"source-whitespace.stdout",source_check.stdout);write(Q/"source-whitespace.stderr",source_check.stderr)
 prior=B/"qualification/rea-failure-factory-source-commit-v2";failed=json.loads((prior/"terminal.json").read_bytes())
 assert failed["state"]=="FAIL"and "exit status 2"in failed["traceback"]
 for name in("driver.py","terminal.json","sparse-add.stdout","sparse-add.stderr"):write(P/"commit-preflight-failure-v2"/name,(prior/name).read_bytes())
 raw=Path("/Users/qianqi/.local/state/hepta-runtime-mac-worker/terminals/dpty-1bcc349a87acfeb14ef9d01cb6b963dc79b61ce2ddfb26938dc099ecfef2d47f/output.log").read_bytes()
 assert len(raw)==4070;write(P/"commit-preflight-failure-v2/pty-output.log",raw)
 save(P/"commit-preflight-failure-v2/receipt.json",{
 "state":"RAW_PTY_WHITESPACE_DIAGNOSTIC_RETAINED","all_tree_style_gate_passed":False,"raw_pty_bytes_modified":False,
 "actual_factory_source_check_exit":source_check.returncode,"full_diagnostic_warning_count":len(warnings),
 "diagnostic":"The blanket text whitespace check rejects retained CRLF terminal output. Preserve that evidence byte-for-byte; independently check the actual factory source and original-source files.",
 "native_execution":False,"original_native_qualification":False})
 write(P/"commit-source-final.py",Path(__file__).read_bytes())
 for name in("raw-pty-whitespace.stdout","raw-pty-whitespace.stderr","source-whitespace.stdout","source-whitespace.stderr"):
  write(P/"commit-preflight-failure-v2"/name,(Q/name).read_bytes())
 for n,pin in first.items():assert capture(S/n)[1]==pin
 names=selected();pins={n:capture(S/n)[1]for n in names}
 subprocess.run(["git","add","--",*names],cwd=S,check=True)
 assert sorted(os.fsdecode(x)for x in git("diff","--cached","--name-only","-z").split(b"\0")if x)==names
 for n in names:assert git("show",":"+n)==(S/n).read_bytes()
 subprocess.run(["git","-c","core.pager=cat","commit","-m","Add pure Failure factory source candidate and fixed original requests"],cwd=S,check=True)
 commit=git("rev-parse","HEAD").decode().strip();tree=git("rev-parse","HEAD^{tree}").decode().strip()
 assert git("rev-parse","HEAD^").decode().strip()==head
 assert not git("diff","--name-only")and not git("diff","--cached","--name-only")
 for n in names:
  assert git("show",commit+":"+n)==(S/n).read_bytes()
  assert capture(S/n)[1]==pins[n]
 result={"state":"PASS_SOURCE_ONLY_COMMITTED","head":commit,"tree":tree,"parent":head,"paths":len(names),
 "source_sha256":"b2d69aa940587b189e8b4acef742aa30fe89c8714ac4143c40edfe0ea936b778",
 "cases":443,"stdin_sha256":"9552857d4ac40e2f166e54aa15e3b3af0b0fc7babf0bf4fc3bd622e9c9a9143c",
 "native_execution":False,"native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
 "source_style_gate_passed":True,"raw_pty_style_failure_preserved":True,"paused_btree_v3_included":False,
 "seconds":time.monotonic()-started}
except BaseException:
 result={"state":"FAIL","traceback":traceback.format_exc(),"seconds":time.monotonic()-started};raise
finally:
 (Q/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
