import os,sys,json,hashlib,struct,stat,zipfile,time,traceback
from pathlib import Path
os.umask(0o077);root=Path('/Users/qianqi/HeptaRuntimeTasks/hia-runtime-2de-original-ci-cold-diagnosis-20261203-2c4ada-v8');root.mkdir(mode=0o700)
spec=json.load(sys.stdin);(root/'reader.py').write_text(spec.pop('reader_source'));start=time.monotonic_ns()
report={'schema':'hia.original-hosted-cold-receipt-diagnosis.v1','status':'HOLD','artifact_id':15710055625,'runtime_commit':'2de659c36f5e2fdec6713fe14f32c2ce2037286f','hepta_commit':'c981ee2e9a51406803735c230177321c5cdf59b4','full_archive_read':False,'full_archive_sha256_verified':False,'product_reexecuted':False,'original_ci_promoted':False}
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def stable(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
try:
 authority=root/'exact-d6-authorities';authority.mkdir(mode=0o700)
 for name,row in spec['authorities'].items():
  raw=row['content'].encode();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
  (authority/name).write_bytes(raw)
 report['authorities']={name:{'git_blob':row['git_blob'],**pin(row['content'].encode())} for name,row in spec['authorities'].items()}
 readers=root/'exact-readers';readers.mkdir(mode=0o700)
 for name,raw in spec['readers'].items():(readers/name).write_text(raw)
 (root/'normalized-receipt-reader-terminal.json').write_text(json.dumps(spec['receipt_reader_terminal'],sort_keys=True,indent=2)+'\n')
 receipt_root=Path('/Users/qianqi/HeptaRuntimeTasks/hia-runtime-2de-original-ci-native-receipts-20261203-2c4ada-v6')
 receipt_report=json.loads((receipt_root/'REPORT.json').read_bytes())
 assert receipt_report['status']=='PASS_SELECTED_ORIGINAL_NATIVE_RECEIPTS'
 original={}
 for path,row in receipt_report['members'].items():
  b=(receipt_root/row['saved']).read_bytes();assert pin(b)=={'bytes':row['bytes'],'sha256':row['sha256']} and b.hex()==row['hex']
  original[path]=b
 def bysuffix(suffix):
  values=[b for p,b in original.items() if p.endswith(suffix)];assert len(values)==1;return values[0]
 def sub(b):
  assert len(b)==128 and b[:8]==b'HIASBR01'
  w=struct.unpack('<16Q',b)
  assert w[12]==w[13]==w[15]==1 and w[5]==w[6] and w[7]==w[8] and w[9]==w[10]==w[11]==0
  return {'exit_code':struct.unpack_from('<q',b,8)[0],'stop_reason':w[2],'raw_wait_status':w[3],'pid':w[4],'stdout_seen':w[5],'stdout_stored':w[6],'stderr_seen':w[7],'stderr_stored':w[8],'complete':True,'durable':True,'reaped':True,'elapsed_ns':w[14],**pin(b)}
 def owner(b,parent):
  assert len(b)>=256 and b[:8]==b'HIACOR01'
  w=struct.unpack_from('<32Q',b)
  assert w[3]==parent and w[6]==180 and w[7]==3000000000 and w[5]-w[4]==180000000000
  assert w[20]-w[19]==3000000000 and w[25:29]==(4096,16384,65536,1) and w[29:]==(0,0,0)
  assert w[18]<=4096 and w[16]<=16384 and len(b)==256+w[18]*48+w[16]*40
  processes=[struct.unpack_from('<6Q',b,256+i*48) for i in range(w[18])]
  events=[struct.unpack_from('<5Q',b,256+w[18]*48+i*40) for i in range(w[16])]
  assert all(row[4]==w[2] for row in processes) and len({row[0] for row in processes})==len(processes)
  assert w[12]==w[13]==w[22]==1 and w[14]==w[15]==w[17]==w[21]==w[24]==0
  assert w[4]<=w[19]<=w[23]<=w[20] and all(w[4]<=e[1]<=w[23] for e in events)
  return {'status_code':w[1],'owner_pid':w[2],'request_parent_pid':w[3],'start_ns':w[4],'deadline_ns':w[5],'budget_seconds':w[6],'cleanup_budget_ns':w[7],'leader_pid':w[8],'leader_exit_code':struct.unpack_from('<q',b,72)[0],'deadline_exceeded':bool(w[10]),'normal_leader_observation':bool(w[11]),'final_scan_empty':bool(w[12]),'echild':bool(w[13]),'cleanup_timed_out':bool(w[21]),'leader_reaped':bool(w[22]),'remaining_processes':w[24],'work_ns':w[19]-w[4],'cleanup_ns':w[23]-w[19],'processes':[{'pid':p[0],'start_ticks':p[1],'pgid':p[2],'sid':p[3],'parent':p[4],'flags':p[5]} for p in processes],'events':[{'kind':e[0],'at_ns':e[1],'pid':e[2],'a':e[3],'b':e[4]} for e in events],**pin(b)}
 boot=sub(bysuffix('/00-bootstrap.receipt'));cold=sub(bysuffix('/01-cold.receipt'))
 tool=owner(bysuffix('/toolchain/process-owner.receipt'),boot['pid']);qual=owner(bysuffix('/cold/process-owner.receipt'),cold['pid'])
 assert boot['exit_code']==0 and boot['stop_reason']==0 and cold['exit_code']==1 and cold['stop_reason']==0
 assert tool['status_code']==0 and not tool['deadline_exceeded'] and tool['leader_exit_code']==0
 assert qual['status_code']==2 and qual['deadline_exceeded'] and qual['leader_exit_code']==124
 build=bysuffix('/00-bootstrap.stdout');assert len(build)==128 and build[:8]==b'HIATBOK1'
 bw=struct.unpack_from('<8Q',build);assert bw[1:8]==(1,7,1882,47,188299,3573,0)
 report['outer_bootstrap']=boot;report['outer_cold']=cold;report['inner_toolchain']=tool;report['inner_cold']=qual
 report['build_receipt']={'magic':'HIATBOK1','version':bw[1],'stages':bw[2],'source_count':bw[3],'installed_count':bw[4],'source_manifest_bytes':bw[5],'toolchain_manifest_bytes':bw[6],'source_manifest_sha256':build[64:96].hex(),'toolchain_manifest_sha256':build[96:128].hex(),**pin(build)}
 trace_root=Path('/Users/qianqi/HeptaRuntimeTasks/hia-runtime-2de-original-ci-exec-trace-20261203-2c4ada-v7')
 tb=(trace_root/'native-owner.exec.trace').read_bytes();assert pin(tb)=={'bytes':5184233,'sha256':'eb1356def242354dfeb29b7c09db0468581b0927afad8104907102ff969d5c02'}
 lines=tb.decode().splitlines()
 report['trace']={**pin(tb),'line_count':len(lines),'execve_count':sum(' execve(' in l for l in lines),'execveat_count':sum(' execveat(' in l for l in lines)}
 for pid in (4810,4815,4816,24811,24812,26373):
  matches=[{'line':i+1,'text':l} for i,l in enumerate(lines) if l.split(' ',1)[0]==str(pid) and (' execve(' in l or ' execveat(' in l)]
  report['trace'][str(pid)+'_exec']=matches
 report.update(status='PASS_ORIGINAL_FAILURE_DIAGNOSIS',diagnosis='Original toolchain completed; original qualification owner observed its fixed 180-second deadline, then completed original 3-second cleanup with no remaining descendants. Original CI remains failed.',cpu_hotspot_proven=False)
except BaseException as e:report.update(error=repr(e),traceback=traceback.format_exc())
report['elapsed_ns']=time.monotonic_ns()-start
(root/'DIAGNOSIS.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if report['status']!='PASS_ORIGINAL_FAILURE_DIAGNOSIS':
 print(json.dumps(report,sort_keys=True));sys.exit(1)
files={}
def add(label,p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
 b=p.read_bytes();assert stable(s)==stable(p.lstat())
 files[label]=(p,b,stable(s))
add('original-directory/ZIP-DIRECTORY.json',Path('/Users/qianqi/HeptaRuntimeTasks/hia-runtime-2de-original-installed-ci-20261203-2c4ada-v3/ZIP-DIRECTORY.json'))
add('original-acceptance/acceptance-original-report.json',Path('/Users/qianqi/HeptaRuntimeTasks/hia-runtime-2de-original-installed-ci-20261203-2c4ada-v4/acceptance-original-report.json'))
for label,p in [('selected-failure',Path('/Users/qianqi/HeptaRuntimeTasks/hia-runtime-2de-original-ci-cold-failure-20261203-2c4ada-v5')),('selected-receipts',receipt_root),('selected-trace',trace_root)]:
 for x in sorted(p.iterdir()):
  if x.is_file():add(label+'/'+x.name,x)
for x in sorted(root.rglob('*')):
 if x.is_file():add('diagnosis/'+str(x.relative_to(root)),x)
index={'schema':'hia.original-hosted-cold-selected-evidence-index.v1','scope':'Selected complete original members, original central directory, exact retrieval readers, D6 authority sources and independent decoder; not the full 225656251-byte Actions artifact or every earlier transfer attempt.','full_actions_archive_read':False,'product_reexecuted':False,'entries':{n:{'source':str(p),**pin(b)} for n,(p,b,stamp) in files.items()}}
ib=(json.dumps(index,sort_keys=True,indent=2)+'\n').encode();(root/'INDEX.json').write_bytes(ib)
archive=root/'original-cold-failure-selected-evidence.zip'
with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
 for n,(p,b,stamp) in files.items():z.writestr(n,b)
 z.writestr('INDEX.json',ib)
with zipfile.ZipFile(archive) as z:
 assert z.testzip() is None and len(z.namelist())==len(files)+1
 for n,(p,b,stamp) in files.items():assert z.read(n)==b and stable(p.lstat())==stamp
 assert z.read('INDEX.json')==ib
ab=archive.read_bytes();out={'schema':'hia.original-hosted-cold-selected-evidence-publication.v1','status':'PASS_SELECTED_EVIDENCE_CUSTODY','members':len(files)+1,'logical_bytes':sum(len(v[1]) for v in files.values())+len(ib),'archive':{'path':str(archive),**pin(ab),'git_blob':hashlib.sha1(b'blob '+str(len(ab)).encode()+b'\0'+ab).hexdigest()},'index':pin(ib),'diagnosis':pin((root/'DIAGNOSIS.json').read_bytes()),'original_ci_status':'failure','product_reexecuted':False,'full_actions_archive_read':False}
(root/'PUBLICATION.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(out,sort_keys=True));print(json.dumps({'inner_toolchain':tool['work_ns'],'inner_cold':qual['work_ns'],'cold_cleanup':qual['cleanup_ns'],'trace':report['trace']},sort_keys=True))
