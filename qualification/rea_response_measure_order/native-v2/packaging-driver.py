from pathlib import Path
import hashlib,json,stat,time
R=Path('/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5');S=R/'source-public-file3';B=R/'rea-response-portable-proof-v1'
P=S/'qualification/rea_response_measure_order/native-v2';P.mkdir(mode=0o755,parents=True)
start=time.monotonic();inputs=json.loads((B/'package-inputs.json').read_bytes())
C=R/'rea-response-complete-cas-v1';desktop=C/'received/complete.tar.gz';dr=json.loads((C/'received/archive-terminal.json').read_bytes())
overlay=B/'mac-overlay/complete.tar.gz';orr=json.loads((B/'mac-overlay/terminal.json').read_bytes())
assert dr['passed']and orr['passed']
sources=[]
for directory in('authoring/rea_response_measure_v1','authoring/rea_response_order_v1','authoring/rea_response_order_v2'):
 sources.extend(p for p in sorted((S/directory).rglob('*'))if p.is_file())
for name in('rea_response_measure','rea_response_order_elf','rea_response_order_elf_retained'):
 sources.extend([S/('native/'+name+'.hepta'),S/('native/'+name+'.composition.json')])
registration={};mode_changes=[]
for p in sources:
 st=p.lstat();assert stat.S_ISREG(st.st_mode)and st.st_nlink==1
 b=p.read_bytes();name=str(p.relative_to(S));before_mode=stat.S_IMODE(st.st_mode)
 if before_mode!=0o644:p.chmod(0o644);mode_changes.append({'path':name,'before_mode':before_mode,'after_mode':0o644})
 assert p.read_bytes()==b
 registration[name]={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_mode':'100644'}
def write(path,data):
 assert not path.exists();path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data);path.chmod(0o644)
def jsonraw(value):return(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
archives=[]
for label,src,receipt in[('desktop',desktop,dr),('mac-overlay',overlay,orr)]:
 folder=P/label;folder.mkdir(mode=0o755);parts=[];full=hashlib.sha256();n=0
 with src.open('rb')as f:
  ordinal=0
  while True:
   raw=f.read(24*1024*1024)
   if not raw:break
   name=label+'/part-'+str(ordinal).zfill(4)+'.gzpart';write(P/name,raw)
   h=hashlib.sha256(raw).hexdigest();assert hashlib.sha256((P/name).read_bytes()).hexdigest()==h
   parts.append({'path':name,'bytes':len(raw),'sha256':h});full.update(raw);n+=len(raw);ordinal+=1
 assert(n,full.hexdigest())==(receipt['archive_bytes'],receipt['archive_sha256'])
 archives.append({'name':label,'bytes':n,'sha256':full.hexdigest(),'manifest_sha256':receipt['manifest_sha256'],'parts':parts})
write(P/'package.json',jsonraw({'schema':'hepta.runtime.rea-response-evidence-package.v1','archives':archives,'native_product_rerun':False}))
write(P/'verify.py',inputs['verifier'].encode());write(P/'README.md',inputs['note'].encode())
native=json.loads((C/'mac-native-readback-v2/native/terminal.json').read_bytes());reader=json.loads((C/'mac-native-readback-v2/terminal.json').read_bytes())
assert native['state']=='PASS'and reader['passed']and reader['returncode']==0
qualification={'schema':'hepta.runtime.rea-response-measure-order-qualification.v1','native':native,'mandatory_original_frame_readback':reader,'desktop_archive':dr,'mac_overlay':orr,'source_registration':registration,'source_mode_normalizations':mode_changes,'qualified_components':['rea_response_measure','rea_response_order_elf_retained'],'historical_candidate_not_upgraded':'rea_response_order_elf','scope':'Immutable ELF RecordOrder and original response measurement; writer/session/default public Runtime not qualified','public_qualified':False,'whole_runtime_qualified':False}
write(P/'qualification.json',jsonraw(qualification));write(P/'source-registration.json',jsonraw(registration))
write(P/'mac-overlay-source-identities-before.json',(B/'mac-overlay/source-identities-before.json').read_bytes())
write(P/'mac-overlay-source-identities-after.json',(B/'mac-overlay/source-identities-after.json').read_bytes())
for old,new in[(C/'mac-native-readback-v2/wait-terminal.json','mac-reader-wait-terminal.json'),(C/'mac-native-readback-v2/native/full-frame-readback.json','original-frame-readback.json'),(C/'mac-native-readback-v1/terminal.json','old-mac-outer-failure.json')]:write(P/new,old.read_bytes())
for p in sources:
 row=registration[str(p.relative_to(S))];b=p.read_bytes();assert len(b)==row['bytes']and hashlib.sha256(b).hexdigest()==row['sha256']and stat.S_IMODE(p.stat().st_mode)==0o644
out={'passed':True,'source_paths':len(registration),'proof_files':sum(p.is_file()for p in P.rglob('*')),'archives':[{k:v for k,v in x.items()if k!='parts'}for x in archives],'parts':sum(len(x['parts'])for x in archives),'seconds':time.monotonic()-start,'portable_readback_pending':True}
(B/'packaging-terminal.json').write_bytes(jsonraw(out));print(json.dumps(out),flush=True)
