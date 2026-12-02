# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual native XXH3 and complete Archive data-codec differential."""
from pathlib import Path
import argparse,hashlib,itertools,json,random,struct,subprocess,sys,time
SHA=lambda v:hashlib.sha256(v).hexdigest()
def framed(magic,op,raw,seed=0):
 return magic+struct.pack("<3Q",op,seed,len(raw))+raw if magic==b"HRAH3Q01"else magic+struct.pack("<3Q",op,len(raw),0)+raw
def stream(frames):return b"".join(struct.pack("<I",len(v))+v for v in frames)
def split(raw):
 rows=[];at=0
 while at<len(raw):
  assert len(raw)-at>=4
  size=struct.unpack_from("<I",raw,at)[0];at+=4;assert len(raw)-at>=size
  rows.append(raw[at:at+size]);at+=size
 return rows
def checksum_corpus():
 rows=[];rng=random.Random(0x3A11D00D)
 lengths=sorted(set(range(0,261))|{2**k+d for k in range(9,21)for d in(-1,0,1)}|{1024*i+d for i in range(1,5)for d in(-1,0,1)})
 for size in lengths:
  pattern=bytes(rng.randrange(256)for _ in range(min(size,4096)))
  raw=(pattern*((size+4095)//4096))[:size]if size>4096 else pattern
  for seed in(0,1,0xffffffffffffffff,rng.getrandbits(64)):
   rows.append(("xxh3/length-seed",framed(b"HRAH3Q01",1,raw,seed)))
 for size in(1,3,4,8,9,16,17,32,33,64,65,96,97,128,129,160,224,240,241,255,256,1023,1024,1025,4096):
  for byte in(0,0xff,0x80):
   for seed in(0,0x8000000000000000,0x0123456789abcdef):
    rows.append(("xxh3/extreme-data",framed(b"HRAH3Q01",1,bytes([byte])*size,seed)))
 return rows
def codec_corpus():
 from qualify_durable_audit_record import corpus as record_corpus
 canonical=lambda v:json.dumps(v,ensure_ascii=True,separators=(",",":")).encode()
 rbase=dict(request_id="f"*64,owner="a"*64,tool_name="_"*64,state="unknown",accepted_unix_ms=0,elapsed_ms=None)
 sbase=dict(device=0,inode=0,mode=0,uid=0,links=0,length=0,modified=[0,0],changed=[0,0])
 rows=[];seen=set()
 def add(label,raw,ops=(1,3,4)):
  for op in ops:
   value=framed(b"HRAACQ01",op,raw)
   if value not in seen:seen.add(value);rows.append((label+"/op"+str(op),value))
 for label,frame in record_corpus():
  if struct.unpack_from("<Q",frame,8)[0]!=1:continue
  raw=frame[32:];add("record/"+label,b'{"record":'+raw+b',"stamp":'+canonical(sbase)+b'}')
 for i,order in enumerate(itertools.permutations(sbase)):
  if i>=256:break
  add("stamp/permutation",canonical(dict(record=rbase,stamp={k:sbase[k]for k in order})))
 rng=random.Random(0xAC01D3B)
 for i in range(192):
  rr=dict(rbase,accepted_unix_ms=rng.getrandbits(128),state=("unknown","completed","failed")[i%3],elapsed_ms=rng.getrandbits(64)if i%2 else None)
  ss=dict(device=rng.getrandbits(64),inode=rng.getrandbits(64),mode=rng.getrandbits(32),uid=rng.getrandbits(32),links=rng.getrandbits(64),length=rng.getrandbits(64),modified=[rng.randrange(-(1<<63),1<<63),rng.randrange(-(1<<63),1<<63)],changed=[rng.randrange(-(1<<63),1<<63),rng.randrange(-(1<<63),1<<63)])
  add("typed/random",canonical(dict(record=rr,stamp=ss)))
  add("typed/sequence",canonical([list(rr.values()),list(ss.values())]))
 for k in sbase:
  values=[None,True,False,{},[],"0",0.0,-1,0,1,(1<<32)-1,1<<32,(1<<64)-1,1<<64,(1<<128)-1]
  if k in("modified","changed"):
   values += [[x,y]for x in(-(1<<63)-1,-(1<<63),-1,0,(1<<63)-1,1<<63)for y in(-(1<<63),0,(1<<63)-1)]
   values += [[0],[],[0,0,0],[1.0,0],["0",0],[None,0]]
  for value in values:add("stamp/type-"+k,canonical(dict(record=rbase,stamp=dict(sbase,**{k:value}))))
  ss=dict(sbase);del ss[k];add("stamp/missing-"+k,canonical(dict(record=rbase,stamp=ss)))
  raw=canonical(dict(record=rbase,stamp=sbase));needle=b'"stamp":'+canonical(sbase)
  for spelling in(k,"".join("\\u%04x"%ord(c)for c in k)):
   duplicate=canonical(sbase)[:-1]+b',"' +spelling.encode()+b'":0}'
   add("stamp/duplicate-"+k,raw.replace(needle,b'"stamp":'+duplicate))
 base=canonical(dict(record=rbase,stamp=sbase))
 for raw in[base+b"0",base+b"\0",b" "*65536+base,base+b" "*65536,canonical([rbase,sbase]),canonical([rbase,sbase,None]),canonical([rbase]),b"[]",b"{}",base[:-1]+b',"x":0}',base[:-1]+b',"record":null}',base.replace(b'"record"',b'"\\u0072ecord"'),base.replace(b'"stamp"',b'"\\u0073tamp"')]:
  add("entry/structure",raw)
 for n in(2047,2048,2049,4096,65536):
  rr=dict(rbase,tool_name="x"*n);add("legacy/no-record-read-bound",canonical(dict(record=rr,stamp=sbase)))
 # Complete original full-width vectors, encoded independently for decoder/view inputs.
 def compact(rr,ss):
  state={"unknown":0,"completed":1,"failed":2}[rr["state"]];elapsed=rr["elapsed_ms"]
  v=b"HAR1"+bytes.fromhex(rr["request_id"])+bytes.fromhex(rr["owner"])+rr["accepted_unix_ms"].to_bytes(16,"big")
  v+=bytes([elapsed is not None])+(elapsed or 0).to_bytes(8,"big")+bytes([state])
  v+=struct.pack(">QQIIQQqqqq",ss["device"],ss["inode"],ss["mode"],ss["uid"],ss["links"],ss["length"],*ss["modified"],*ss["changed"])
  return v+bytes([len(rr["tool_name"])])+rr["tool_name"].encode()
 extreme=dict(device=(1<<64)-1,inode=(1<<64)-2,mode=(1<<32)-1,uid=(1<<32)-2,links=(1<<64)-3,length=(1<<64)-4,modified=[-(1<<63),-1],changed=[(1<<63)-1,999999999])
 for state in("unknown","completed","failed"):
  for timestamp in(0,1<<64,(1<<128)-1):
   for elapsed in(None,0,(1<<64)-1):
    rr=dict(rbase,state=state,accepted_unix_ms=timestamp,elapsed_ms=elapsed);value=compact(rr,extreme)
    add("original/full-width",canonical(dict(record=rr,stamp=extreme)));add("original/compact",value,(2,4));add("original/stamp",value[94:166],(5,))
 good=compact(rbase,extreme)
 for n in range(len(good)+1):add("compact/truncation",good[:n],(2,4))
 for i in range(len(good)):
  for value in(0,1,2,3,64,255):
   add("compact/mutation",good[:i]+bytes([value])+good[i+1:],(2,4))
 for n in(0,1,71,72,73,104):add("stamp/frame",bytes(n),(5,))
 for suffix in(b"\0",b"x",b"{}",b" "):add("compact/tail",good+suffix,(2,4))
 return rows
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--hash-manifest",type=Path,required=True);p.add_argument("--codec-manifest",type=Path,required=True);p.add_argument("--reference",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.source/"scripts"));from hia_native_loader import NativeModule
 files=[p for p in a.source.rglob("*")if p.is_file()];pins=lambda:{str(p.relative_to(a.source)):dict(bytes=len(v),sha256=SHA(v))for p in files for v in[p.read_bytes()]}
 before=pins();(a.output/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 manifests=[a.hash_manifest,a.codec_manifest];mraw=[x.read_bytes()for x in manifests];oracle_raw=a.reference.read_bytes()
 rows=checksum_corpus()+codec_corpus();wires=[v for _,v in rows];raw=stream(wires);(a.output/"input.bin").write_bytes(raw)
 (a.output/"cases.json").write_text(json.dumps([dict(ordinal=i,label=k,bytes=len(v),sha256=SHA(v))for i,(k,v)in enumerate(rows)],sort_keys=True,indent=2)+"\n")
 started=time.monotonic();process=subprocess.run([str(a.reference)],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
 (a.output/"original.stdout").write_bytes(process.stdout);(a.output/"original.stderr").write_bytes(process.stderr)
 original=dict(returncode=process.returncode,elapsed_seconds=time.monotonic()-started,binary_sha256=SHA(oracle_raw),input_sha256=SHA(raw))
 (a.output/"original-terminal.json").write_text(json.dumps(original,sort_keys=True,indent=2)+"\n");assert process.returncode==0 and not process.stderr
 expected=split(process.stdout);assert len(expected)==len(rows)
 failures=[];actual=[];controls=[];categories={};native_start=time.monotonic()
 with NativeModule(manifests[0],manifest_sha256=SHA(mraw[0]))as hash_module,NativeModule(manifests[1],manifest_sha256=SHA(mraw[1]))as codec_module:
  with hash_module.session(output_capacity=32,workspace_capacity=512)as hs,codec_module.session(output_capacity=131072,workspace_capacity=16384)as cs:
   for i,((label,wire),want)in enumerate(zip(rows,expected)):
    got=(hs if wire.startswith(b"HRAH3Q01")else cs).invoke(wire);actual.append(got)
    domain=label.split("/",1)[0];categories[domain]=categories.get(domain,0)+1
    if got!=want:failures.append(dict(ordinal=i,label=label,input_sha256=SHA(wire),expected_sha256=SHA(want),actual_sha256=SHA(got),expected_hex=want.hex()if len(want)<512 else None,actual_hex=got.hex()if len(got)<512 else None))
  for module,magic,workspace in[(hash_module,b"HRAH3Q01",512),(codec_module,b"HRAACQ01",16384)]:
   valid=next(v for (label,v),e in zip(rows,expected)if v.startswith(magic)and struct.unpack_from("<Q",e,8)[0]==0)
   for wire in(b"",valid[:31],b"X"+valid[1:],valid[:8]+struct.pack("<Q",0)+valid[16:],valid+b"x",valid[:16]+struct.pack("<Q",0xffffffffffffffff)+valid[24:]if magic==b"HRAACQ01"else valid[:24]+struct.pack("<Q",0xffffffffffffffff)+valid[32:]):
    ret,out,_=module.invoke_raw(wire,output_capacity=131072,workspace_capacity=workspace,output_fill=0x6d,workspace_fill=0x3c)
    assert ret==0xffffffff and out==b"\x6d"*131072,(magic,"invalid-frame",ret)
    controls.append(dict(kind="invalid-frame",domain=magic.decode(),input_sha256=SHA(wire),ret=ret))
   for oc,wc in((0,workspace),(31,workspace),(131072,0),(131072,workspace-1)):
    ret,out,_=module.invoke_raw(valid,output_capacity=oc,workspace_capacity=wc,output_fill=0x6d,workspace_fill=0x3c)
    assert ret==0xfffffffe and out==b"\x6d"*oc,(magic,"capacity",ret)
    controls.append(dict(kind="capacity",domain=magic.decode(),output_capacity=oc,workspace_capacity=wc,ret=ret))
 actual_raw=stream(actual);(a.output/"native.stdout").write_bytes(actual_raw);after=pins();(a.output/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n")
 report=dict(schema="hepta.runtime.redb-native-data-qualification.v1",passed=not failures and before==after and oracle_raw==a.reference.read_bytes()and mraw==[p.read_bytes()for p in manifests],cases=len(rows),native_calls=len(rows)+len(controls),categories=categories,failures=failures,controls=controls,original=original,source_unchanged=before==after,native_elapsed_seconds=time.monotonic()-native_start,input_bytes=len(raw),input_sha256=SHA(raw),original_stdout_sha256=SHA(process.stdout),native_stdout_sha256=SHA(actual_raw),redb_transaction_qualified=False,public_gateway_qualified=False)
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in("controls","failures")},sort_keys=True))
 if failures:print(json.dumps(failures[:12],sort_keys=True))
 raise SystemExit(0 if report["passed"]else 1)
if __name__=="__main__":main()
