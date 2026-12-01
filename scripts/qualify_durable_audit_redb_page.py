# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original redb leaf/branch data comparison, with fatal malformed accessors isolated."""
from pathlib import Path
import argparse,hashlib,itertools,json,random,resource,signal,struct,subprocess,sys,time
SHA=lambda v:hashlib.sha256(v).hexdigest()
NONE=(1<<64)-1
def stream(values):return b"".join(struct.pack("<I",len(v))+v for v in values)
def split(raw):
 values=[];at=0
 while at<len(raw):
  assert len(raw)-at>=4
  n=struct.unpack_from("<I",raw,at)[0];at+=4;assert n<=len(raw)-at
  values.append(raw[at:at+n]);at+=n
 return values
def frame(page,fk,fv,op=1,index=0,query=b""):
 return b"HRRBPG01"+struct.pack("<7Q",op,NONE if fk is None else fk,NONE if fv is None else fv,len(query),index,len(page),0)+page+query
def page_fixture(kind,n,fk,fv,rng):
 keys=sorted((i.to_bytes(4,"big")+(bytes([i%251])*(i%7)))if fk is None else i.to_bytes(8,"big")[-min(fk,8):].rjust(fk,b"\0")if fk else b"" for i in range(n))
 if kind==1:
  values=[rng.randbytes((i*17)%129 if fv is None else fv)for i in range(n)]
  start=4+(4*n if fk is None else 0)+(4*n if fv is None else 0)
  ends=[];data=bytearray()
  for k in keys:data.extend(k);ends.append(start+len(data))
  vend=[]
  for v in values:data.extend(v);vend.append(start+len(data))
  h=bytearray([1,0])+bytearray(struct.pack("<H",n))
  if fk is None:h.extend(struct.pack("<"+"I"*n,*ends))
  if fv is None:h.extend(struct.pack("<"+"I"*n,*vend))
  h.extend(data)
 else:
  start=8+24*(n+1)+(4*n if fk is None else 0);data=b"".join(keys);ends=[];at=start
  for k in keys:at+=len(k);ends.append(at)
  h=bytearray([2,0])+bytearray(struct.pack("<H",n))+bytearray(4)
  h.extend(rng.randbytes(16*(n+1)))
  for i in range(n+1):h.extend(struct.pack("<Q",rng.getrandbits(64)))
  if fk is None:h.extend(struct.pack("<"+"I"*n,*ends))
  h.extend(data)
 size=max(4096,1<<(len(h)-1).bit_length());h.extend(rng.randbytes(size-len(h)))
 return bytes(h),keys
def corpus():
 rng=random.Random(0xB7EE4411);rows=[];bad=[];seen=set()
 def add(label,raw,target=rows):
  if raw not in seen:seen.add(raw);target.append((label,raw))
 fixtures=[]
 for fk,fv,n in itertools.product((None,0,1,5,8,16,32),(None,0,1,8),(0,1,2,3,7,31,127,512)):
  page,keys=page_fixture(1,n,fk,fv,rng);fixtures.append((page,fk,fv,keys))
 for fk,n in itertools.product((None,0,1,5,8,16,32),(0,1,2,3,7,31,127,512)):
  page,keys=page_fixture(2,n,fk,None,rng);fixtures.append((page,fk,None,keys))
 for page,fk,fv,keys in fixtures:
  add("checksum",frame(page,fk,fv))
  for i in sorted(set((0,1,len(keys)//2,max(0,len(keys)-1),len(keys),len(keys)+1,NONE))):add("entry",frame(page,fk,fv,2,i))
  queries={b"",b"\0",b"\xff",b"\0"*16,b"\xff"*32}
  for k in keys[:2]+keys[-2:]:queries.update((k,k+b"\0",k[:-1]))
  for q in sorted(queries):add("binary-search",frame(page,fk,fv,3,query=q))
 base,keys=page_fixture(1,7,None,None,rng)
 branch,bkeys=page_fixture(2,7,None,None,rng)
 for page in(base,branch):
  for at in range(min(256,len(page))):
   for v in(0,255):
    changed=bytearray(page);changed[at]=v;add("checksum-mutations",frame(changed,None,None))
  for size in(4,5,7,8,11,15,16,19,31,32,63,127,255,511,1023,2047,4095):
   add("checksum-truncation",frame(page[:size],None,None))
  for fk,fv in((NONE,NONE),(0,0),(1,8),(0xffffffff,0xffffffff)):
   for count in(0,1,2,255,65535):
    changed=bytearray(page);struct.pack_into("<H",changed,2,count)
    add("checksum-width-count",frame(changed,None if fk==NONE else fk,None if fv==NONE else fv))
 for _ in range(320):
  size=rng.choice((4,5,8,16,31,32,63,128,256,512,4096));page=bytearray(rng.randbytes(size));page[0]=rng.choice((1,2))
  struct.pack_into("<H",page,2,rng.choice((0,1,2,7,255,65535)))
  fk=rng.choice((None,0,1,5,8,32,0xffffffff));fv=rng.choice((None,0,1,8,0xffffffff))
  op=rng.choice((2,3));index=rng.choice((0,1,2,255,65535,NONE));query=rng.randbytes(rng.randrange(17))if op==3 else b""
  add("malformed-accessor",frame(page,fk,fv,op,index,query),bad)
 # A bad key slice must remain fatal even if a later value offset is absent.
 h=bytearray(12);h[0]=1;struct.pack_into("<H",h,2,3);struct.pack_into("<I",h,4,0)
 add("key-fault-before-value-none",frame(h,None,None,2,0),bad)
 return rows,bad
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--reference",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.source/"scripts"));from hia_native_loader import NativeModule
 files=sorted(p for p in a.source.rglob("*")if p.is_file());pins=lambda:{str(p.relative_to(a.source)):dict(bytes=len(v),sha256=SHA(v))for p in files for v in[p.read_bytes()]}
 before=pins();mraw=a.manifest.read_bytes();binary=a.reference.read_bytes();(a.output/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 rows,bad=corpus();raw=stream([v for _,v in rows]);(a.output/"input.bin").write_bytes(raw)
 (a.output/"cases.json").write_text(json.dumps([dict(ordinal=i,label=k,bytes=len(v),sha256=SHA(v))for i,(k,v)in enumerate(rows)],sort_keys=True,indent=2)+"\n")
 start=time.monotonic();pr=subprocess.run([str(a.reference)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
 (a.output/"original.stdout").write_bytes(pr.stdout);(a.output/"original.stderr").write_bytes(pr.stderr);original=dict(returncode=pr.returncode,elapsed_seconds=time.monotonic()-start,input_sha256=SHA(raw),stdout_sha256=SHA(pr.stdout));(a.output/"original-terminal.json").write_text(json.dumps(original,sort_keys=True,indent=2)+"\n")
 assert pr.returncode==0 and not pr.stderr,(pr.returncode,pr.stderr.decode(errors="replace"))
 expected=split(pr.stdout);assert len(expected)==len(rows);actual=[];failures=[];controls=[];faults=[];cats={};statuses={};start=time.monotonic()
 def core_off():resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 with NativeModule(a.manifest,manifest_sha256=SHA(mraw))as module:
  with module.session(output_capacity=128,workspace_capacity=512)as session:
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
     ok=status==128 and not pr.stdout;wanted="SIGABRT"
    else:
     exp=split(pr.stdout)if pr.returncode==0 and not pr.stderr else []
     ok=len(exp)==1 and got==exp[0];wanted=exp[0].hex()if len(exp)==1 else"unexpected-original-exit"
    fault=dict(ordinal=i,label=label,input_sha256=SHA(wire),original_returncode=pr.returncode,native_status=status,native_hex=got.hex(),matched=ok);faults.append(fault)
    fault["elapsed_seconds"]=time.monotonic()-tick
    with(a.output/"malformed-results.jsonl").open("a")as journal:journal.write(json.dumps(fault,sort_keys=True)+"\n")
    if not ok:failures.append(dict(domain="isolated-malformed-accessor",ordinal=i,label=label,expected=wanted,actual=got.hex(),original_returncode=pr.returncode))
  good=rows[0][1]
  invalid=(b"",good[:63],good[:-1],good+b"x",b"X"+good[1:],good[:8]+struct.pack("<Q",0)+good[16:],good[:16]+struct.pack("<Q",1<<32)+good[24:],good[:24]+struct.pack("<Q",1<<32)+good[32:],good[:32]+struct.pack("<Q",1)+good[40:],good[:48]+struct.pack("<Q",3)+good[56:],good[:56]+struct.pack("<Q",1)+good[64:])
  for wire in invalid:
   ret,out,w=module.invoke_raw(wire,output_capacity=128,workspace_capacity=512,output_fill=0x55,workspace_fill=0x6d)
   assert ret==0xffffffff and out==b"\x55"*128 and w==b"\x6d"*512
   controls.append(dict(kind="invalid-frame",input_sha256=SHA(wire),ret=ret))
  for oc,wc in((0,512),(127,512),(128,0),(128,511)):
   ret,out,w=module.invoke_raw(good,output_capacity=oc,workspace_capacity=wc,output_fill=0x55,workspace_fill=0x6d)
   assert ret==0xfffffffe and out==b"\x55"*oc and w==b"\x6d"*wc
   controls.append(dict(kind="capacity",output_capacity=oc,workspace_capacity=wc,ret=ret))
 out=stream(actual);(a.output/"native.stdout").write_bytes(out);(a.output/"malformed-results.json").write_text(json.dumps(faults,sort_keys=True,indent=2)+"\n")
 after=pins();(a.output/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n");stable=before==after and mraw==a.manifest.read_bytes()and binary==a.reference.read_bytes()
 report=dict(schema="hepta.runtime.original-redb-page-differential.v1",passed=stable and not failures,cases=len(rows),isolated_malformed_cases=len(bad),original_fatal_cases=sum(r["original_returncode"]==-signal.SIGABRT for r in faults),native_calls=len(rows)+len(bad)+len(controls),failures=failures,categories=cats,original_statuses=statuses,original=original,private_controls=controls,manifest_sha256=SHA(mraw),oracle_sha256=SHA(binary),source_unchanged=stable,native_elapsed_seconds=time.monotonic()-start,native_stdout_sha256=SHA(out),redb_transactions_qualified=False,public_gateway_qualified=False)
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("failures","private_controls")},sort_keys=True))
 if failures:print(json.dumps(failures[:8],sort_keys=True))
 raise SystemExit(0 if report["passed"]else 1)
if __name__=="__main__":main()
