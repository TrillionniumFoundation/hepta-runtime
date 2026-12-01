from pathlib import Path
import ctypes,gzip,hashlib,json,mmap,os,random,resource,signal,stat,struct,time,traceback
B=Path(__file__).resolve().parent
P=B/'build'
SHA=lambda b:hashlib.sha256(b).hexdigest()
SIZE=524288;MASK=(1<<64)-1
libc=ctypes.CDLL(None,use_errno=True)
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
assert libc.prctl(36,1,0,0,0)==0
PRIVATE=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p)
ENTRY=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def rec(p):
 st=p.lstat();assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p
 raw=p.read_bytes();return {'bytes':len(raw),'sha256':SHA(raw),'mode':stat.S_IMODE(st.st_mode)}
expected=json.loads((B/'build-files.json').read_bytes())
names=sorted(expected)
before={n:rec(P/n) for n in names}
assert all(before[n]==expected[n] for n in names)
(B/'source-before.json').write_text(json.dumps(before,sort_keys=True,indent=2)+'\n')
original=(P/'base/module.image.bin').read_bytes();candidate=(P/'writer-native-1/module.image.bin').read_bytes()
assert len(original)==198106 and SHA(original)=='9a086548ced4d423895508413fadffd01ce891751cba8d191cd0b2f329aba824'
assert len(candidate)==198394 and SHA(candidate)=='a4bd5bcc97a8603b46f4faec1f00c10c8be9f71aca3d77384be067977f345528'
manifest_raw=(P/'writer-native-1/manifest.json').read_bytes()
assert SHA(manifest_raw)=='d9c5a7add3f79389224e1a64c8a81287b136d6f9a4d432106901c68d7b0b30d1'
manifest=json.loads(manifest_raw)
assert manifest['image_sha256']==SHA(candidate) and manifest['source_sha256']==before['base/rea-response-writer.hepta']['sha256']
assert not manifest['lowering']['product_is_direct_B3_output']
bindings_raw=(P/'lowering/input-binding.json').read_bytes();bindings=json.loads(bindings_raw)
assert SHA(bindings_raw)==manifest['lowering']['input_binding_sha256']=='025a4edc05915e829e9826fc8636977ade33d8cbaad138dce9b69edc82dc6f37'
stage=(P/'stage-1/module.image.bin').read_bytes()
assert SHA(stage)==manifest['lowering']['stage_image_sha256']=='f7de6d1f8f5cd40fa0c9edad4e0d8532e80f5fa7dc4853cfbd140a974cd044b9'
assert json.loads((P/'terminal.json').read_bytes())['state']=='PASS'
assert (P/'writer-native-2/module.image.bin').read_bytes()==candidate
assert (P/'stage-2/module.image.bin').read_bytes()==stage
maps=[]
def image(raw):
 mm=mmap.mmap(-1,len(raw),prot=3);mm[:]=raw;a=ctypes.addressof(ctypes.c_ubyte.from_buffer(mm));assert libc.mprotect(a,len(raw),5)==0
 maps.append((mm,a,raw));return a
oldaddr=image(original);newaddr=image(candidate);stageaddr=image(stage)
offsets={t['alias']:t['function_offset'] for t in bindings['targets']}
assert offsets=={'load':196260,'put':197183}
functions={name:(PRIVATE(oldaddr+offset),PRIVATE(newaddr+offset)) for name,offset in offsets.items()}
storage=mmap.mmap(-1,SIZE,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=3)
address=ctypes.addressof(ctypes.c_ubyte.from_buffer(storage))
rng=random.Random(20261128);cases=[]
def string(label,payload=b'a'*16,**kw):
 item={'label':label,'kind':'string','payload_hex':payload.hex(),'w':131072,'wc':65536,'o':8192,'oc':2048,'args':64,'result':256,'stage':1,'mode':2,'at':4096,'pos':0,'size':len(payload),'written':0,'limit':1024}
 item.update(kw);cases.append(item)
for val in range(256):string('repeated-byte-'+str(val),bytes([val])*16)
for j in range(32):string('mixed-'+str(j),bytes(rng.randrange(256) for _ in range(32)),pos=j%8)
for payload,kind in [(b'a'*32,'ascii'),(b'\0'*32,'nul')]:
 for pos,size in [(0,0),(0,1),(0,7),(0,8),(1,8),(1,9),(7,15),(8,16),(16,16),(17,16),(MASK,16),(0,MASK),(MASK,MASK)]:
  string(kind+'-extent-'+str(pos)+'-'+str(size),payload,pos=pos,size=size)
 for lim in [0,1,7,8,47,48,49,64,1024,MASK]:
  string(kind+'-limit-'+str(lim),payload,limit=lim)
 for written in [1,7,8,47,48,63,64,1023,1024,1025,MASK-70,MASK-64,MASK-63,MASK-7,MASK]:
  string(kind+'-written-'+str(written),payload,written=written)
 for cap in [0,1,63,64,65,71,72,111,112,119,120,127,128]:
  string(kind+'-output-cap-'+str(cap),payload,oc=cap)
 for cap in [0,7,512,1288,1296,1304,1312,1320,1327,1328,4096,4103,4104]:
  string(kind+'-workspace-cap-'+str(cap),payload,wc=cap)
 for at in [0,1,64,1320,65528,65529,65535,65536,MASK-7,MASK]:
  string(kind+'-data-at-'+str(at),payload,at=at)
 for stagevalue in [0,2,3,MASK]:
  string(kind+'-stage-'+str(stagevalue),payload,stage=stagevalue)
 for mode in [0,1,4,8,MASK]:
  string(kind+'-mode-'+str(mode),payload,mode=mode,pos=16,size=16)
 for change,label in [({'o':131072+4096},'output-in-work'),({'o':131072-64,'oc':256},'output-cross-work'),({'args':131072+64},'args-in-work'),({'result':131072+512},'result-in-work'),({'args':8192+32},'args-in-output'),({'result':8192+68},'result-in-output'),({'result':64},'result-at-args'),({'result':64+16},'result-in-args'),({'o':8192,'w':8256,'wc':65536},'adjacent-and-overlap')]:
  string(kind+'-alias-'+label,payload,**change)
for kind in ['load','put']:
 for length in [0,1,7,8,9,15,16,31,32]:
  for index in sorted(set([0,1,7,8,max(0,length-1),length,MASK])):
   cases.append({'label':kind+'-'+str(length)+'-'+str(index),'kind':kind,'view':131072,'length':length,'index':index,'value':rng.getrandbits(64),'args':64,'result':256})
 for change,label in [({'view':64},'view-is-args'),({'view':256},'view-is-result'),({'args':131072},'args-is-view'),({'result':131072},'result-is-view'),({'result':64},'result-is-args'),({'result':80},'result-in-args')]:
  item={'label':kind+'-alias-'+label,'kind':kind,'view':131072,'length':64,'index':0,'value':rng.getrandbits(64),'args':64,'result':256};item.update(change);cases.append(item)
cases=[c for c in cases if c['kind'] in ('load','put')]
inherited_word_cases=len(cases)
for kind in ['load','put']:
 for alignment in range(8):
  for index in (0,1,7,8,15,24):
   cases.append(dict(label=kind+'-unaligned-'+str(alignment)+'-'+str(index),kind=kind,view=131072+alignment,length=32,index=index,value=rng.getrandbits(64),args=64+alignment,result=256+alignment))
 for length in range(1,8):
  for index in range(length):
   cases.append(dict(label=kind+'-partial-bound-'+str(length)+'-'+str(index),kind=kind,view=131072,length=length,index=index,value=rng.getrandbits(64),args=64,result=256))
 for length in (MASK,MASK-1,MASK-7,MASK-63):
  for index in (0,1,7):
   cases.append(dict(label=kind+'-extent-wrap-'+str(length)+'-'+str(index),kind=kind,view=131072,length=length,index=index,value=rng.getrandbits(64),args=64,result=256))
 for shift in (0,1,7,8,15,16,23,24,31,40,47):
  item=dict(label=kind+'-result-args-shift-'+str(shift),kind=kind,view=131072,length=64,index=0,value=rng.getrandbits(64),args=64,result=64+shift);cases.append(item)
  item=dict(label=kind+'-result-view-shift-'+str(shift),kind=kind,view=131072,length=64,index=0,value=rng.getrandbits(64),args=64,result=131072+shift);cases.append(item)
 for ordinal in range(32):
  length=rng.randrange(1,129);index=rng.randrange(length+2)
  cases.append(dict(label=kind+'-seeded-'+str(ordinal),kind=kind,view=131072+rng.randrange(8),length=length,index=index,value=rng.getrandbits(64),args=64,result=256))
(B/'cases.json').write_text(json.dumps(cases,sort_keys=True,indent=2)+'\n')
def prepare(c):
 raw=bytearray(b'\xa5'*SIZE)
 if c['kind']=='string':
  w=c['w'];payload=bytes.fromhex(c['payload_hex']);raw[w+4096:w+4096+len(payload)]=payload
  for off,value in [(1288,c['mode']),(1296,c['at']),(1304,c['size']),(1312,c['pos']),(1320,c['stage'])]:struct.pack_into('<Q',raw,w+off,value)
  struct.pack_into('<8Q',raw,c['args'],address+c['o'],c['oc'],address+w,c['wc'],c['written'],0,c['limit'],0)
 else:
  raw[c['view']:c['view']+64]=bytes(range(64));pack=[address+c['view'],c['length'],c['index'],0]
  if c['kind']=='put':pack.extend([c['value'],0])
  struct.pack_into('<'+'Q'*len(pack),raw,c['args'],*pack)
 return bytes(raw)
rows=[];constructor_rows=[];start=time.monotonic()
def snapshot(folder,name,raw):
 data=gzip.compress(raw,compresslevel=1,mtime=0);(folder/(name+'.bin.gz')).write_bytes(data)
 return {'bytes':len(raw),'sha256':SHA(raw),'gzip_bytes':len(data),'gzip_sha256':SHA(data)}
try:
 for j,c in enumerate(cases):
  folder=B/('case-'+str(j).zfill(4));folder.mkdir(mode=0o700)
  initial=prepare(c);snapshot(folder,'before',initial);captures=[];exits=[];rusage=[]
  for lane,fn in zip(['original','candidate'],functions[c['kind']]):
   storage[:]=initial;parent=os.getpid();pid=os.fork()
   if pid==0:
    try:
     resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(5,5))
     if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
     if libc.prctl(4,0,0,0,0)!=0:os._exit(120)
     result=fn(address+c['args'],address+c['result'])
     struct.pack_into('<Q',storage,SIZE-16,result);os._exit(0)
    except BaseException:os._exit(121)
   got,status,usage=os.wait4(pid,0);assert got==pid
   exitcode=os.waitstatus_to_exitcode(status);captured=storage[:]
   captures.append(captured);exits.append(exitcode);rusage.append({'user':usage.ru_utime,'system':usage.ru_stime,'maxrss':usage.ru_maxrss})
   snapshot(folder,lane+'-after',captured)
  row={'case':j,'label':c['label'],'kind':c['kind'],'exits':exits,'usage':rusage,'shared_bytes':SIZE,'sha256':[SHA(x) for x in captures],'raw_returns':[struct.unpack_from('<Q',x,SIZE-16)[0] if ex==0 else None for x,ex in zip(captures,exits)],'exact':exits[0]==exits[1] and captures[0]==captures[1]}
  (folder/'result.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row)
  assert row['exact'],row
  assert exits[0] in (0,-signal.SIGILL),row
  if j%100==0:print(json.dumps({'private_completed':j+1,'seconds':time.monotonic()-start}),flush=True)
 wire=b'HRWWST01'+struct.pack('<Q',len(original))+original
 controls=[('valid',wire,len(candidate),65536,len(candidate)),('short-input',wire[:-1],len(candidate),65536,0xffffffff),('extra-input',wire+b'\0',len(candidate),65536,0xffffffff),('short-output',wire,len(candidate)-1,65536,0xfffffffe),('zero-output',wire,0,65536,0xfffffffe),('short-workspace',wire,len(candidate),65535,0xfffffffe)]
 for at in [0,7,8,15,16,16+78,16+196260,16+196270,16+197183,16+197193,len(wire)-1]:
  mutated=bytearray(wire);mutated[at]^=1;controls.append(('mutation-'+str(at),bytes(mutated),len(candidate),65536,0xffffffff))
 fn=ENTRY(stageaddr);guard=b'\x8e'*64
 for j,(label,raw,oc,wc,want) in enumerate(controls):
  folder=B/('constructor-'+str(j).zfill(2));folder.mkdir(mode=0o700)
  ib=ctypes.create_string_buffer(guard+raw+guard);ob=ctypes.create_string_buffer(guard+b'\xa5'*oc+guard);wb=ctypes.create_string_buffer(guard+b'\x5a'*wc+guard)
  returned=fn(ctypes.addressof(ib)+64,len(raw),ctypes.addressof(ob)+64,oc,ctypes.addressof(wb)+64,wc)
  for buf,n in [(ib,len(raw)),(ob,oc),(wb,wc)]:assert buf.raw[:64]==buf.raw[64+n:128+n]==guard
  assert ib.raw[64:64+len(raw)]==raw
  output=ob.raw[64:64+oc];workspace=wb.raw[64:64+wc]
  snapshot(folder,'input',raw);snapshot(folder,'output',output);snapshot(folder,'workspace',workspace)
  row={'label':label,'return':returned,'wanted':want,'output_sha256':SHA(output),'workspace_sha256':SHA(workspace)}
  (folder/'result.json').write_text(json.dumps(row)+'\n');constructor_rows.append(row)
  assert returned==want,row
  assert output==(candidate if label=='valid' else b'\xa5'*oc),row
 after={n:rec(P/n) for n in names};assert before==after
 (B/'source-after.json').write_text(json.dumps(after,sort_keys=True,indent=2)+'\n')
 for mm,a,raw in maps:assert ctypes.string_at(a,len(raw))==raw
 children=Path('/proc/self/task/'+str(os.getpid())+'/children').read_text().strip();assert not children,children
 assert any(r['exits'][0]==-signal.SIGILL for r in rows) and any(r['exits'][0]==0 for r in rows)
 result={'passed':True,'inherited_word_cases':inherited_word_cases,'private_pairs':len(rows),'native_calls':len(rows)*2,'normal':sum(r['exits'][0]==0 for r in rows),'original_SIGILL':sum(r['exits'][0]==-signal.SIGILL for r in rows),'constructor_controls':len(constructor_rows),'seconds':time.monotonic()-start,'source_unchanged':True,'adopted':[],'reference_executed':False,'whole_public_qualified':False}
except BaseException:
 result={'passed':False,'private_pairs':len(rows),'constructor_controls':len(constructor_rows),'seconds':time.monotonic()-start,'error':traceback.format_exc()}
finally:
 (B/'result.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result),flush=True)
 storage.close()
 for mm,a,raw in maps:mm.close()
if not result['passed']:raise SystemExit(1)
