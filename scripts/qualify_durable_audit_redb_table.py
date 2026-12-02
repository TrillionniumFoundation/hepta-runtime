# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Differential actual original redb table types and the five actual Audit schemas."""
from pathlib import Path
import argparse,hashlib,itertools,json,random,resource,signal,struct,subprocess,sys,time
SHA=lambda v:hashlib.sha256(v).hexdigest()
def stream(values):return b"".join(struct.pack("<I",len(v))+v for v in values)
def split(raw):
 values=[];at=0
 while at<len(raw):
  assert len(raw)-at>=4
  n=struct.unpack_from("<I",raw,at)[0];at+=4;assert n<=len(raw)-at
  values.append(raw[at:at+n]);at+=n
 return values
def frame(raw,role=0):return b"HRTBDQ01"+struct.pack("<3Q",2 if role else 1,role,len(raw))+raw
def fixture(role,rng,kind=3,root=1,fk=None,fv="expected",ka=1,va=1,kt=None,vt=None):
 if kt is None:kt=b"\x01&str"if role==5 else b"\x01&[u8]"
 if vt is None:vt=b"\x01u8"if role==2 else b"\x01u64"if role==4 else b"\x01&[u8]"
 if fv=="expected":fv=1 if role==2 else 8 if role==4 else None
 h=bytearray(rng.randbytes(64));h[0]=kind;h[9]=root
 h[42]=0 if fk is None else rng.choice((1,2,255))
 if fk is not None:struct.pack_into("<I",h,43,fk)
 h[47]=0 if fv is None else rng.choice((1,2,255))
 if fv is not None:struct.pack_into("<I",h,48,fv)
 struct.pack_into("<3I",h,52,ka,va,len(kt));return bytes(h)+kt+vt
def corpus():
 rng=random.Random(0x7AB1E4411);rows=[];bad=[];seen=set()
 def add(label,raw,role=0,target=rows):
  wire=frame(raw,role)
  if wire not in seen:seen.add(wire);target.append((label,wire))
 for role in range(1,6):
  for kind,root,fk,fv in itertools.product((3,4),(0,1,2,255),(None,0,1,8,0xffffffff),(None,0,1,8,0xffffffff)):
   raw=fixture(role,rng,kind,root,fk,fv);add("roundtrip",raw);add("five-schema",raw,role)
  for ka,va in itertools.product((0,1,2,8,0xffffffff),repeat=2):
   raw=fixture(role,rng,ka=ka,va=va);add("alignment",raw);add("ordered-schema-errors",raw,role)
  base=fixture(role,rng)
  for at in range(1,60):
   for byte in(0,1,255):
    changed=bytearray(base);changed[at]=byte;add("definition-header-mutation",changed);add("mutation-schema",changed,role)
  for kc,vc,kname,vname in itertools.product(range(1,5),range(1,5),(b"",b"&[u8]",b"&str",b"u8",b"u64",b"\0","审计🙂".encode()),(b"",b"&[u8]",b"u8",b"u64","é\0".encode())):
   raw=fixture(role,rng,kt=bytes([kc])+kname,vt=bytes([vc])+vname)
   add("type-name",raw);add("type-identity",raw,role)
  for size in range(len(base)):
   add("truncated-original",base[:size],role,bad)
  for kind in(0,1,2,5,255):
   changed=bytearray(base);changed[0]=kind;add("legacy-or-invalid-kind",changed,role,bad)
  for kn in(0,1,len(base)-64,len(base)-63,0xffffffff):
   changed=bytearray(base);struct.pack_into("<I",changed,60,kn);add("type-length",changed,role,bad)
  for classbyte in(0,5,255):
   for at in(64,64+struct.unpack_from("<I",base,60)[0]):
    changed=bytearray(base);changed[at]=classbyte;add("invalid-type-class",changed,role,bad)
  for rawname in(b"\x80",b"\xc0\x80",b"\xed\xa0\x80",b"\xf4\x90\x80\x80",b"\xe0\x80\x80",b"\xf0\x80\x80\x80",b"\xc2",b"\xf0\x9f\x99"):
   for key in(False,True):
    raw=fixture(role,rng,kt=b"\x01"+rawname if key else None,vt=b"\x01"+rawname if not key else None)
    add("invalid-type-utf8",raw,role,bad)
 for n in(127,255,256,4096,65536):
  raw=fixture(1,rng,kt=b"\x01"+b"x"*n,vt=b"\x04"+("ℤ🙂"*17).encode())
  add("long-type-name",raw);add("long-type-mismatch",raw,1)
 return rows,bad
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--reference",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.source/"scripts"));from hia_native_loader import NativeModule
 files=sorted(p for p in a.source.rglob("*")if p.is_file());pins=lambda:{str(p.relative_to(a.source)):dict(bytes=len(v),sha256=SHA(v))for p in files for v in[p.read_bytes()]}
 before=pins();mraw=a.manifest.read_bytes();binary=a.reference.read_bytes();(a.output/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 rows,bad=corpus();raw=stream([v for _,v in rows]);(a.output/"input.bin").write_bytes(raw)
 (a.output/"cases.json").write_text(json.dumps([dict(ordinal=i,label=k,bytes=len(v),sha256=SHA(v))for i,(k,v)in enumerate(rows)],sort_keys=True,indent=2)+"\n")
 start=time.monotonic();pr=subprocess.run([str(a.reference)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
 (a.output/"original.stdout").write_bytes(pr.stdout);(a.output/"original.stderr").write_bytes(pr.stderr)
 original=dict(returncode=pr.returncode,elapsed_seconds=time.monotonic()-start,input_sha256=SHA(raw),stdout_sha256=SHA(pr.stdout))
 (a.output/"original-terminal.json").write_text(json.dumps(original,sort_keys=True,indent=2)+"\n")
 assert pr.returncode==0 and not pr.stderr,(pr.returncode,pr.stderr.decode(errors="replace"))
 expected=split(pr.stdout);assert len(expected)==len(rows);actual=[];failures=[];faults=[];controls=[];cats={};statuses={};start=time.monotonic()
 def core_off():resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 capacity=max(192+len(v)-32 for _,v in rows+bad)
 with NativeModule(a.manifest,manifest_sha256=SHA(mraw))as module:
  with module.session(output_capacity=capacity,workspace_capacity=0)as session:
   for i,((label,wire),want)in enumerate(zip(rows,expected)):
    got=session.invoke(wire);actual.append(got);cats[label]=cats.get(label,0)+1;status=struct.unpack_from("<Q",want,8)[0];statuses[str(status)]=statuses.get(str(status),0)+1
    if got!=want:failures.append(dict(ordinal=i,label=label,input_sha256=SHA(wire),expected=want.hex(),actual=got.hex()))
   (a.output/"native.stdout").write_bytes(stream(actual))
   (a.output/"normal-results.json").write_text(json.dumps(dict(cases=len(rows),failures=failures,categories=cats,statuses=statuses),sort_keys=True,indent=2)+"\n")
   fd=a.output/"malformed-originals";fd.mkdir()
   for i,(label,wire)in enumerate(bad):
    tick=time.monotonic();raw=stream([wire]);pr=subprocess.run([str(a.reference)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3,preexec_fn=core_off)
    (fd/(str(i)+".input")).write_bytes(raw);(fd/(str(i)+".stdout")).write_bytes(pr.stdout);(fd/(str(i)+".stderr")).write_bytes(pr.stderr)
    got=session.invoke(wire);status=struct.unpack_from("<Q",got,8)[0]
    if pr.returncode==-signal.SIGABRT:
     ok=status==128 and len(got)==32 and not pr.stdout;wanted="SIGABRT"
    else:
     exp=split(pr.stdout)if pr.returncode==0 and not pr.stderr else []
     ok=len(exp)==1 and got==exp[0];wanted=exp[0].hex()if len(exp)==1 else"unexpected-original-exit"
    fault=dict(ordinal=i,label=label,input_sha256=SHA(wire),original_returncode=pr.returncode,native_status=status,native_hex=got.hex(),matched=ok,elapsed_seconds=time.monotonic()-tick);faults.append(fault)
    with(a.output/"malformed-results.jsonl").open("a")as journal:journal.write(json.dumps(fault,sort_keys=True)+"\n")
    if not ok:failures.append(dict(domain="isolated-malformed-definition",ordinal=i,label=label,expected=wanted,actual=got.hex(),original_returncode=pr.returncode))
  good=rows[0][1]
  invalid=(b"",good[:31],good[:-1],good+b"x",b"X"+good[1:],good[:8]+struct.pack("<Q",0)+good[16:],good[:8]+struct.pack("<Q",3)+good[16:],good[:16]+struct.pack("<Q",1)+good[24:],good[:8]+struct.pack("<2Q",2,0)+good[24:],good[:8]+struct.pack("<2Q",2,6)+good[24:],good[:24]+struct.pack("<Q",len(good))+good[32:])
  for wire in invalid:
   ret,out,w=module.invoke_raw(wire,output_capacity=capacity,workspace_capacity=0,output_fill=0x55)
   assert ret==0xffffffff and out==b"\x55"*capacity and w==b""
   controls.append(dict(kind="invalid-frame",input_sha256=SHA(wire),ret=ret))
  for oc in(0,31,32,191,192+len(good)-33):
   ret,out,w=module.invoke_raw(good,output_capacity=oc,workspace_capacity=0,output_fill=0x55)
   assert ret==0xfffffffe and out==b"\x55"*oc and w==b""
   controls.append(dict(kind="capacity",output_capacity=oc,ret=ret))
 out=stream(actual);(a.output/"malformed-results.json").write_text(json.dumps(faults,sort_keys=True,indent=2)+"\n")
 after=pins();(a.output/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n")
 stable=before==after and mraw==a.manifest.read_bytes()and binary==a.reference.read_bytes()
 report=dict(schema="hepta.runtime.original-redb-table-differential.v1",passed=stable and not failures,cases=len(rows),isolated_malformed_cases=len(bad),original_fatal_cases=sum(r["original_returncode"]==-signal.SIGABRT for r in faults),native_calls=len(rows)+len(bad)+len(controls),failures=failures,categories=cats,original_statuses=statuses,original=original,private_controls=controls,manifest_sha256=SHA(mraw),oracle_sha256=SHA(binary),source_unchanged=stable,native_elapsed_seconds=time.monotonic()-start,native_stdout_sha256=SHA(out),actual_original_methods=["InternalTableDefinition::from_bytes","InternalTableDefinition::as_bytes","InternalTableDefinition::check_match","TypeName::from_bytes","TypeName::to_bytes"],redb_transactions_qualified=False,public_gateway_qualified=False)
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("failures","private_controls")},sort_keys=True))
 if failures:print(json.dumps(failures[:4],sort_keys=True))
 raise SystemExit(0 if report["passed"]else 1)
if __name__=="__main__":main()
