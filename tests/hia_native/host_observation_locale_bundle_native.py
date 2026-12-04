#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise six actual locale HIA images, complete buffers, retained results and descriptor custody."""
from pathlib import Path
import argparse,atexit,ctypes,gzip,hashlib,json,os,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda t:int.from_bytes(t.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
OLD=("probe","system_io","command","text","fields","lexeme","value","canonical","sha","namespace","errno")
NEW=("locale_data","locale_paths","locale_alias","locale_charset","startup_policy","codec")
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
U64=lambda base,at:ctypes.c_uint64.from_address(base+at).value
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","inputs","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--library-sha256",required=True);a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 rows=json.loads(a.inputs.read_bytes());mods={k:NativeModule(row["manifest"],manifest_sha256=row["sha256"]) for k,row in rows.items()}
 assert hashlib.sha256(a.library.read_bytes()).hexdigest()==a.library_sha256;lib=ctypes.CDLL(str(a.library));apis={}
 for prefix in ("host_observation_bundle_","host_observation_locale_bundle_"):
  for suffix,args,result in (("create",[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_int64),("invoke",[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),("output",[ctypes.c_void_p],ctypes.c_void_p),("release",[ctypes.c_void_p],ctypes.c_int64),("destroy",[ctypes.c_void_p],ctypes.c_int64)):
   f=getattr(lib,prefix+suffix);f.argtypes=args;f.restype=result;apis[prefix+suffix]=f
 create,invoke,output,release,destroy=[apis["host_observation_locale_bundle_"+k] for k in ("create","invoke","output","release","destroy")]
 corpus=gzip.open(out/"complete-native-buffers.bin.gz","xb",compresslevel=1);atexit.register(corpus.close);digest=hashlib.sha256();calls=[];callbacks=[];failures=[];started=time.monotonic()
 def record(kind,parts):
  head=PACK(kind,len(parts),*[len(x) for x in parts]);body=head+b"".join(parts);position=corpus.tell();corpus.write(body);digest.update(body);return position
 def callback(role):
  real=FN(mods[role]._address)
  def run(ip,insize,op,outsize,wp,worksize):
   try:
    before=[ctypes.string_at(p,n) for p,n in ((ip,insize),(op,outsize),(wp,worksize))]
    code=int(real(ip,insize,op,outsize,wp,worksize))
    after=[ctypes.string_at(p,n) for p,n in ((ip,insize),(op,outsize),(wp,worksize))]
    clones=[ctypes.create_string_buffer(b"\xb7"*32+x+b"\xd3"*32,len(x)+64) for x in before]
    expected=int(real(ctypes.addressof(clones[0])+32,insize,ctypes.addressof(clones[1])+32,outsize,ctypes.addressof(clones[2])+32,worksize))
    copied=[x.raw[32:-32] for x in clones]
    assert code==expected and after==copied and after[0]==before[0],(role,"whole native replay differs")
    assert all(x.raw[:32]==b"\xb7"*32 and x.raw[-32:]==b"\xd3"*32 for x in clones),(role,"guard changed")
    position=record(1,[role.encode(),PACK(code),*before,*after]);calls.append(dict(role=role,code=code,input_bytes=insize,output_bytes=outsize,work_bytes=worksize,record_offset=position))
    return code
   except BaseException as e:
    failures.append(repr(e));return 0xffffffff
  wrapped=FN(run);callbacks.append(wrapped);return ctypes.cast(wrapped,ctypes.c_void_p).value
 addresses={k:callback(k) for k in NEW}
 descriptor=PACK(WORD("HOBLCF02"),2,*[mods[k]._address for k in OLD],0,0,0,*[addresses[k] for k in NEW],0,0);assert len(descriptor)==192
 descriptor_raw=ctypes.create_string_buffer(descriptor,len(descriptor))
 def new():
  ctx=create(descriptor_raw,192);assert ctx>0 and descriptor_raw.raw==descriptor
  assert U64(ctx,12792)==WORD("HOBLST02")
  assert [U64(ctx,12800+i*8) for i in range(6)]==[addresses[k] for k in NEW]
  assert U64(ctx,12440)==U64(ctx,12448)==0
  return ctx
 def direct(role,wire):
  cap=max(16384,len(wire)*4+4096);work=max(8192,len(wire)+4096)
  while True:
   code,body,state=mods[role].invoke_raw(wire,output_capacity=cap,workspace_capacity=work)
   if code==0xfffffffe:cap*=2;work*=2;continue
   if code==0xffffffef:work=struct.unpack_from("<Q",state,208)[0];continue
   if code==0xffffffee:cap=struct.unpack_from("<Q",state,216)[0];continue
   assert code<0xffff0000,(role,code);return body[:code]
 def snapshot(ctx,wire,code):
  state=ctypes.string_at(ctx,16384);work=ctypes.string_at(U64(ctx,104),U64(ctx,112));body=ctypes.string_at(U64(ctx,120),U64(ctx,128))
  return record(2,[wire,PACK(code),state,work,body])
 def run(ctx,label,role,wire,mode):
  expected=direct(role,wire);which=7+NEW.index(role);request=PACK(WORD("HOBLPQ01"),1,which,len(wire),0,mode,0,0)+wire;buf=ctypes.create_string_buffer(request,len(request))
  code=invoke(ctx,buf,len(request));pos=snapshot(ctx,request,code)
  assert not failures,failures
  assert code==32+len(expected),(label,mode,code,len(expected))
  got=ctypes.string_at(output(ctx),code);assert got==PACK(WORD("HOBLRS01"),1,len(expected),0)+expected,(label,mode,"complete response")
  assert buf.raw==request and U64(ctx,12344)==0 and U64(ctx,12416)==0 and U64(ctx,160)==0
  rootwork=U64(ctx,104);assert U64(rootwork,72)==(3 if mode==6 else 1)
  assert destroy(ctx)==-16 and invoke(ctx,buf,len(request))==0xfffffffc
  assert ctypes.string_at(output(ctx),code)==got
  assert release(ctx)==0 and not output(ctx) and release(ctx)==-22
  return dict(label=label,role=role,mode=mode,result_bytes=len(expected),record_offset=pos)
 archive_path=Path("/usr/lib/locale/locale-archive");data=archive_path.read_bytes();name=b"en_US.UTF-8"
 cache_path=next(p for p in (Path("/usr/lib/gconv/gconv-modules.cache"),Path("/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache")) if p.is_file());cache=cache_path.read_bytes()
 cases=[
  ("archive","locale_data",PACK(WORD("HLOCQ001"),1,2,len(name),len(data),0,0,0)+name+data),
  ("charset","locale_charset",PACK(WORD("HLOCGQ01"),1,5,4,len(cache),0,0,0)+b"UTF-8"+b"utf8"+cache),
  ("codec","codec",PACK(WORD("HOBERQ01"),1,2,1,1,4,0,0)+b"A\xe9\r\n")]
 # Build all variable frames from complete byte lengths; do not copy declared lengths from fixture guesses.
 def path_request(name,path,default):return PACK(WORD("HLOCPQ01"),1,0,len(name),len(path),len(default),0,0)+name+path+default
 cases.insert(1,("path","locale_paths",path_request(b"en_US.utf8@euro",b"/a:/b",b"/usr/lib/locale")))
 adata=b"key one\nKEY two\nx x\n";cases.insert(2,("alias","locale_alias",PACK(WORD("HLOCAQ01"),1,3,len(adata),0,0,0,0)+b"key"+adata))
 env=[b"PATH=/usr/bin:/bin",b"LC_CTYPE=C",b"PYTHONUTF8=0",b"PYTHONCOERCECLOCALE=warn"]
 envwire=b"".join(PACK(len(x))+x for x in env);loc=b"C";codes=b"ANSI_X3.4-1968";target=b"C.UTF-8";tc=b"UTF-8"
 startup=PACK(WORD("HOBSPR01"),1,1,len(env),len(envwire),len(loc),len(codes),len(target),len(tc),0,0,0)+envwire+loc+codes+target+tc
 cases.append(("startup","startup_policy",startup))
 cases.append(("path-explicit-work-and-output-growth","locale_paths",path_request(b"en_US.UTF-8@euro",b"x"*1048577,b"/usr/lib/locale")))
 an=b"x"*131071;cases.append(("charset-short-work-and-output-growth","locale_charset",PACK(WORD("HLOCGQ01"),1,len(an),len(an),len(cache),0,0,0)+an+an+cache))
 large=b"\x80"*1048577;cases.append(("codec-short-output-growth","codec",PACK(WORD("HOBERQ01"),1,2,1,1,len(large),0,0)+large))
 env=[b"PATH=/usr/bin:/bin"]+[b"E"+str(i).encode()+b"=x" for i in range(5000)];envwire=b"".join(PACK(len(x))+x for x in env)
 cases.append(("startup-short-output-growth","startup_policy",PACK(WORD("HOBSPR01"),1,1,len(env),len(envwire),1,len(codes),len(target),len(tc),0,0,0)+envwire+b"C"+codes+target+tc))
 fd_before=len(os.listdir("/proc/self/fd"));ctx=new();rows_success=[]
 for label,role,wire in cases:
  for mode in (0,5,6):rows_success.append(run(ctx,label,role,wire,mode))
 assert destroy(ctx)==0;negative=[]
 for label,role,wire in cases[:6]:
  for mode in (1,2,3,4):
   ctx=new();request=PACK(WORD("HOBLPQ01"),1,7+NEW.index(role),len(wire),0,mode,0,0)+wire;buf=ctypes.create_string_buffer(request,len(request));code=invoke(ctx,buf,len(request));snapshot(ctx,request,code)
   assert code>=0xffff0000 and buf.raw==request and not failures,(label,mode,code,failures)
   assert destroy(ctx)==0;negative.append(dict(role=role,mode=mode,code=code))
 controls=0
 for size in (*range(0,192),193,256):
  assert create(descriptor_raw,size)==-22 and descriptor_raw.raw==descriptor;controls+=1
 for offset in (0,8,104,112,120,128,136,144,152,160,168,176,184):
  values=(0,) if 128<=offset<=168 else (3,0xffffffffffffffff)
  for value in values:
   bad=bytearray(descriptor);struct.pack_into("<Q",bad,offset,value);buffer=ctypes.create_string_buffer(bytes(bad),192);assert create(buffer,192)==-22 and buffer.raw==bytes(bad),(offset,value);controls+=1
 legacy=bytearray(descriptor[:128]);struct.pack_into("<Q",legacy,0,WORD("HOBLCF01"));struct.pack_into("<Q",legacy,8,1);buffer=ctypes.create_string_buffer(bytes(legacy),128);oldcreate=apis["host_observation_bundle_create"];ctx=oldcreate(buffer,128);assert ctx>0
 role,wire=cases[0][1:];request=PACK(WORD("HOBLPQ01"),1,7,len(wire),0,0,0,0)+wire;buffer=ctypes.create_string_buffer(request,len(request));assert invoke(ctx,buffer,len(request))>=0xffff0000 and destroy(ctx)==0;controls+=1
 assert apis["host_observation_bundle_create"](descriptor_raw,192)==-22;controls+=1
 assert not failures;fd_after=len(os.listdir("/proc/self/fd"));assert fd_after==fd_before
 corpus.close()
 report=dict(status="PASS",all_six_new_children_are_actual_hia=True,qualification_only_parent=True,independent_complete_native_buffer_replays=len(calls),successful_parent_calls=len(rows_success),negative_lifetime_controls=len(negative),descriptor_controls=controls,successes=rows_success,negative=negative,callbacks=calls,whole_buffers_sha256=digest.hexdigest(),fd_count_before=fd_before,fd_count_after=fd_after,library=PIN(a.library.read_bytes()),inputs=rows,elapsed_seconds=time.monotonic()-started,actual_filesystem_locale_resolution_qualified=False,complete_startup_qualified=False,complete_hardware_network_public_qualified=False)
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k] for k in ("status","independent_complete_native_buffer_replays","successful_parent_calls","negative_lifetime_controls","descriptor_controls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
