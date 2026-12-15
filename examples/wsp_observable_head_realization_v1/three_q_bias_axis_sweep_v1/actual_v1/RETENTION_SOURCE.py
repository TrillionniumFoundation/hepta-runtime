from pathlib import Path
import base64,hashlib,json,stat,zipfile
R=Path('/dev/shm/wsp_q_bias_axis_inputs_5177_v1');O=R/'actual_retention_v1';O.mkdir(exist_ok=False)
names=['ACTUAL_DISPATCH.json']+['owner_attempt_v1/'+x for x in ('INTENT.json','POPEN_RETURNED.json','OWNER_RESULT.json','stdout.log','stderr.log')]
names+=['scientific_attempt_v1/'+x for x in ('STARTED.json','INPUT_AUDIT.json','AXIS_1_COMPLETED.json','AXIS_2_COMPLETED.json','AXIS_3_COMPLETED.json','RESULTS.json','COMPLETE.json')]
names+=['scientific_attempt_v1/private/'+x for i in (1,2,3) for x in (f'AXIS_{i}.json',f'AXIS_{i}_REGIONS.jsonl')]
actual={'ACTUAL_DISPATCH.json'}|{str(p.relative_to(R)) for d in ('owner_attempt_v1','scientific_attempt_v1') for p in (R/d).rglob('*') if p.is_file()}
assert len(names)==19 and actual==set(names)
def rec(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
raws={}
for n in names:
 p=R/n;a=p.lstat();assert stat.S_ISREG(a.st_mode);b=p.read_bytes();z=p.lstat()
 assert (a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 raws[n]=b
m={'schema':'q-bias-axis-all-original-output-manifest-v1','root_GO_commit':'7915674d39ed25a19d15d5d15178fa6504bd298f','files':{n:rec(b) for n,b in raws.items()},'file_count':19,'raw_bytes':sum(map(len,raws.values())),'new_science':0}
pub=[];archives={}
for k in ('PUBLIC','PRIVATE'):
 selected={n:b for n,b in raws.items() if ('/private/' in n)==(k=='PRIVATE')};p=O/(k+'_ORIGINALS.zip')
 with zipfile.ZipFile(p,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as zz:
  for n,b in selected.items():
   info=zipfile.ZipInfo(n,date_time=(2026,12,15,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=(0o100600)<<16;zz.writestr(info,b)
 with zipfile.ZipFile(p) as zz:
  assert set(zz.namelist())==set(selected) and len(zz.infolist())==len(selected)
  for n,b in selected.items():assert zz.read(n)==b
 b=p.read_bytes();archives[k]={'archive':rec(b),'members':len(selected),'base64':base64.b64encode(b).decode()}
 if k=='PUBLIC':pub=[{'path':n,'content':b.decode(),**rec(b)} for n,b in selected.items()]
m['archives']={k:{**v['archive'],'members':v['members']} for k,v in archives.items()}
mb=(json.dumps(m,sort_keys=True,indent=2)+'\n').encode()
with (O/'ORIGINAL_MANIFEST.json').open('xb') as f:f.write(mb)
packet={'manifest':m,'manifest_raw':mb.decode(),'public_files':pub,'archives':archives,'new_science':0}
with (O/'BYTE_CARRIER.json').open('x') as f:json.dump(packet,f,sort_keys=True)
print(json.dumps(packet,sort_keys=True))
