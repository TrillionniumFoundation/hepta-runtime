from pathlib import Path, PurePosixPath
import urllib.request, hashlib, zipfile, json, signal, os, time
started=time.monotonic_ns()
def alarm(*_):raise TimeoutError('fixed exported evidence readback exceeded 60 seconds')
signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,60)
root=Path('/tmp/hia-r8-batch-failure-readback-47349214998-recovery-v2')
root.mkdir(mode=0o700)
path=root/'original.zip'
with urllib.request.urlopen(URL,timeout=20) as response, path.open('xb') as out:
 while True:
  raw=response.read(1<<20)
  if not raw:break
  out.write(raw)
 out.flush();os.fsync(out.fileno())
blob=path.read_bytes()
assert len(blob)==4596288
assert hashlib.sha256(blob).hexdigest()=='f4f4d737caca4b07347d982d9c11ce6c9b4361ac687b133b890489664b26f96b'
rows=[];values={}
with zipfile.ZipFile(path) as archive:
 infos=archive.infolist();assert len({x.filename for x in infos})==len(infos)
 for item in infos:
  value=archive.read(item);assert len(value)==item.file_size
  rows.append(dict(name=item.filename,bytes=len(value),sha256=hashlib.sha256(value).hexdigest(),crc32='%08x'%item.CRC))
  values[item.filename]=value
report=json.loads(values['report.json']);index=json.loads(values['selected-index.json'])
assert len(values['report.json'])==78449
assert hashlib.sha256(values['report.json']).hexdigest()=='ecafae2e3154f295b0717edd48078556cd3e0f769f1899bfe33484a07085a06a'
assert report['status']=='COMPLETE_FIXED_FAILURE_READBACK' and 'terminal-hold.json' not in values
assert report['original_job']==145079026616 and report['original_run']==47343316296
assert report['decoder']['returncode']==0 and report['decoder']['reaped'] is True
assert report['elapsed_ns']<300*1000000000
assert report['whole_zip']==dict(bytes=688538143,sha256='b5b7e8349812aadbfa6c68bfa0f2e02db1a47dc045f1ed393d9b8b55d51fb2dd')
selected=root/'selected';selected.mkdir(mode=0o700)
for row in index:
 raw=values[row['retained_name']]
 assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
 filename=PurePosixPath(row['retained_name']).name;assert filename.endswith('.bin') and '/' not in filename
 with (selected/filename).open('xb') as out:out.write(raw)
 row['local']=str(selected/filename)
for name in ('report.json','selected-index.json','zip-inventory.json','run.json','job.json','artifact.json'):
 (root/name).write_bytes(values[name])
result=dict(schema='hepta.runtime.fixed-batch-export-independent-readback.v1',status='PASS',artifact=15850196727,
 zip=dict(bytes=len(blob),sha256=hashlib.sha256(blob).hexdigest()),members=rows,
 original_reader_report=report,selected=index,elapsed_ns=time.monotonic_ns()-started,
 old_batch_failure_preserved=True,gate_reexecuted=False)
(root/'independent-readback.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
(root/'reader.py').write_text(SOURCE)
print(json.dumps(dict(status='PASS',root=str(root),zip_members=len(rows),decoded_bytes=sum(x['bytes'] for x in rows),
                     original_elapsed_ns=report['elapsed_ns'],selected=len(index),elapsed_ns=result['elapsed_ns'])))
for row in index:
 name=row['original_name']
 if name.endswith('/batch-write-original/wide.stderr') or name.endswith('/batch-write-original/failure.txt'):
  print('ORIGINAL '+name+' '+json.dumps({k:row[k] for k in ('bytes','sha256','local')}))
  print(values[row['retained_name']].decode('utf-8'))
 if name.endswith('/batch-write-original/result.json'):
  v=json.loads(values[row['retained_name']])
  print('RESULT '+json.dumps(dict(status=v['status'],failure=v.get('failure'),elapsed_seconds=v['elapsed_seconds'],records=v['records']),sort_keys=True))
signal.setitimer(signal.ITIMER_REAL,0)
