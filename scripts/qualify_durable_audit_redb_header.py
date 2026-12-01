# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-original redb header selection/recovery differential; no transaction claims."""
from pathlib import Path
import argparse,hashlib,itertools,json,random,struct,subprocess,sys,time
SHA=lambda v:hashlib.sha256(v).hexdigest()
def stream(values):return b"".join(struct.pack("<I",len(v))+v for v in values)
def split(raw):
 values=[];at=0
 while at<len(raw):
  assert len(raw)-at>=4
  n=struct.unpack_from("<I",raw,at)[0];at+=4;assert n<=len(raw)-at
  values.append(raw[at:at+n]);at+=n
 return values
def oracle(binary,frames,output,label):
 raw=stream(frames);(output/(label+".input")).write_bytes(raw);start=time.monotonic()
 p=subprocess.run([str(binary)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
 (output/(label+".stdout")).write_bytes(p.stdout);(output/(label+".stderr")).write_bytes(p.stderr)
 record=dict(returncode=p.returncode,elapsed_seconds=time.monotonic()-start,input_bytes=len(raw),input_sha256=SHA(raw),stdout_sha256=SHA(p.stdout))
 (output/(label+".terminal.json")).write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
 assert p.returncode==0 and not p.stderr,(label,p.returncode,p.stderr.decode(errors="replace"))
 values=split(p.stdout);assert len(values)==len(frames);return values,record
def corpus(binary,output):
 rng=random.Random(0xA0D17DB44);slot_inputs=[];slot_indices={}
 def slot(tx=0,root=None,root_index=0,nonnull=1,noise=False):
  raw=bytearray(rng.randbytes(112)if noise else b"\0"*112);raw[0]=3
  if not noise:raw[1]=raw[2]=0
  struct.pack_into("<Q",raw,104,tx)
  if root is not None:
   raw[1+root_index]=nonnull;struct.pack_into("<Q",raw,8+32*root_index,root)
   raw[16+32*root_index:40+32*root_index]=rng.randbytes(24)
  raw=bytes(raw)
  if raw not in slot_indices:slot_indices[raw]=len(slot_inputs);slot_inputs.append(raw)
  return slot_indices[raw]
 txs=(0,1,2,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff)
 tids=[slot(tx=t)for t in txs];norm=[]
 for order in range(32):
  for root_index in(0,1):
   for nonnull in(1,2,255):
    norm.append(slot(tx=order,root=(order<<59)|((1<<59)-1),root_index=root_index,nonnull=nonnull))
 for _ in range(96):norm.append(slot(tx=rng.getrandbits(64),noise=True))
 hashframes=[b"HRAH3Q01"+struct.pack("<3Q",1,0,len(v))+v for v in slot_inputs]
 hashes,hash_record=oracle(binary,hashframes,output,"original-slot-checksums")
 slots=[]
 for raw,value in zip(slot_inputs,hashes):
  assert len(value)==32 and value[:8]==b"HRAH3R01"and value[8:16]==b"\0"*8
  slots.append(raw+value[16:32])
 rows=[];seen=set()
 def header(a=0,b=0,god=0,rh=0,rm=16,full=0,tail=1,page=4096,pad=False):
  h=bytearray(rng.randbytes(320)if pad else b"\0"*320);h[:9]=b"redb\x1a\x0a\xa9\x0d\x0a";h[9]=god
  struct.pack_into("<5I",h,12,page,rh,rm,full,tail);h[64:192]=slots[a];h[192:320]=slots[b];return h
 def add(label,h,size=8192,ops=(1,2)):
  for op in ops:
   frame=b"HRAHDQ01"+struct.pack("<3Q",op,4096,size)+h
   if frame not in seen:seen.add(frame);rows.append((label+"/op"+str(op),frame))
 add("base",header())
 for god,a,b,bad in itertools.product(range(8),tids,tids,range(4)):
  h=header(a,b,god)
  for i in range(2):
   if bad&(1<<i):h[64+i*128+112]^=128
  add("selection",h)
 for idx in norm:
  for primary in(0,1):
   add("normalized-valid-slots",header(idx,idx,primary,pad=True))
   add("normalized-secondary",header(tids[0],idx,primary))
 for god in range(256):add("god-byte",header(god=god))
 for i,version in itertools.product(range(2),range(256)):
  h=header();h[64+i*128]=version;add("version",h)
 original=bytes(header())
 for offset in range(320):
  for bit in range(8):
   h=bytearray(original);h[offset]^=1<<bit;add("all-header-bits",h)
 for rh,rm in itertools.product((0,1,2,1048576),(1,2,16,1048576)):
  region=(rh+rm)*4096;minimum=(rh+2)*4096;maximum=4096+1048576*region
  counts=((0,0),(0,1),(0,rm),(1,0),(1,1),(1048576,0),(1048576,1),(1048577,0),(0xffffffff,0xffffffff))
  for full,tail in counts:
   stored=4096+full*region+((rh+tail)*4096 if tail else 0)
   sizes=sorted(set((0,4095,4096,minimum-1,minimum,minimum+1,4096+region,maximum,maximum+1,0xffffffffffffffff,stored&0xffffffffffffffff)))
   for god,size in itertools.product((0,2),sizes):add("layout-geometry",header(god=god,rh=rh,rm=rm,full=full,tail=tail),size)
 for page in(0,1,512,4095,4097,65536,0xffffffff):add("invalid-page",header(page=page))
 for rh,rm in itertools.product((0,1048576,1048577,0xffffffff),(0,1,1048576,1048577,0xffffffff)):
  add("invalid-geometry",header(rh=rh,rm=rm),8192)
  add("invalid-geometry-recovery",header(god=2,rh=rh,rm=rm),8192)
 for _ in range(256):
  god=rng.randrange(8);a=rng.randrange(len(slots));b=rng.randrange(len(slots));h=header(a,b,god,pad=True)
  for i in range(rng.randrange(3)):h[rng.randrange(320)]^=rng.randrange(1,256)
  add("mixed-mutations",h,rng.choice((8191,8192,8193,12288,69632,0xffffffffffffffff)))
 return rows,hash_record
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--reference",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.source/"scripts"));from hia_native_loader import NativeModule
 files=sorted(p for p in a.source.rglob("*")if p.is_file())
 pins=lambda:{str(p.relative_to(a.source)):dict(bytes=len(v),sha256=SHA(v))for p in files for v in[p.read_bytes()]}
 before=pins();(a.output/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 mraw=a.manifest.read_bytes();binary=a.reference.read_bytes();rows,hash_record=corpus(a.reference,a.output)
 (a.output/"cases.json").write_text(json.dumps([dict(ordinal=i,label=k,bytes=len(v),sha256=SHA(v))for i,(k,v)in enumerate(rows)],sort_keys=True,indent=2)+"\n")
 expected,original=oracle(a.reference,[v for _,v in rows],a.output,"original-headers")
 actual=[];failures=[];controls=[];categories={};statuses={};start=time.monotonic()
 with NativeModule(a.manifest,manifest_sha256=SHA(mraw))as module:
  with module.session(output_capacity=512,workspace_capacity=2048)as session:
   for i,((label,frame),want)in enumerate(zip(rows,expected)):
    got=session.invoke(frame);actual.append(got);domain=label.split("/")[0];categories[domain]=categories.get(domain,0)+1
    state=struct.unpack_from("<Q",want,8)[0];statuses[str(state)]=statuses.get(str(state),0)+1
    if got!=want:failures.append(dict(ordinal=i,label=label,input_sha256=SHA(frame),expected_sha256=SHA(want),actual_sha256=SHA(got),expected_hex=want.hex(),actual_hex=got.hex()))
  good=next(v for (_,v),r in zip(rows,expected)if len(r)==512 and r[8:16]==b"\0"*8)
  badframes=(b"",good[:31],good[:-1],good+b"x",b"X"+good[1:],good[:8]+struct.pack("<Q",0)+good[16:],good[:8]+struct.pack("<Q",3)+good[16:],good[:16]+struct.pack("<Q",0)+good[24:],good[:16]+struct.pack("<Q",8192)+good[24:])
  for raw in badframes:
   for oc,wc in((512,2048),(0,0)):
    ret,out,w=module.invoke_raw(raw,output_capacity=oc,workspace_capacity=wc,output_fill=0x7b,workspace_fill=0x46)
    assert ret==0xffffffff and out==b"\x7b"*oc and w==b"\x46"*wc,("invalid-frame",ret)
    controls.append(dict(kind="frame",input_sha256=SHA(raw),output_capacity=oc,workspace_capacity=wc,ret=ret))
  for oc,wc in((0,2048),(31,2048),(32,2048),(511,2048),(512,0),(512,2047)):
   ret,out,w=module.invoke_raw(good,output_capacity=oc,workspace_capacity=wc,output_fill=0x7b,workspace_fill=0x46)
   assert ret==0xfffffffe and out==b"\x7b"*oc,("capacity",ret)
   controls.append(dict(kind="capacity",output_capacity=oc,workspace_capacity=wc,ret=ret))
  body_bad=good[:32]+b"X"+good[33:]
  ret,out,w=module.invoke_raw(body_bad,output_capacity=32,workspace_capacity=2048,output_fill=0x7b,workspace_fill=0x46)
  assert ret==32 and out==b"HRAHDR01"+struct.pack("<3Q",1,0,0)
  controls.append(dict(kind="short-error-response",ret=ret))
 actual_raw=stream(actual);(a.output/"native.stdout").write_bytes(actual_raw);after=pins();(a.output/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n")
 stable=before==after and mraw==a.manifest.read_bytes()and binary==a.reference.read_bytes()
 report=dict(schema="hepta.runtime.original-redb-header-differential.v1",passed=stable and not failures,cases=len(rows),native_calls=len(rows)+len(controls),categories=categories,original_statuses=statuses,original_checksum_construction=hash_record,original=original,manifest_sha256=SHA(mraw),oracle_sha256=SHA(binary),source_unchanged=stable,failures=failures,private_controls=controls,native_elapsed_seconds=time.monotonic()-start,native_stdout_sha256=SHA(actual_raw),redb_transactions_qualified=False,public_gateway_qualified=False)
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("failures","private_controls")},sort_keys=True))
 if failures:print(json.dumps(failures[:5],sort_keys=True))
 raise SystemExit(0 if report["passed"]else 1)
if __name__=="__main__":main()
