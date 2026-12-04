"""Persist fixed successful readback bytes in a new data-only Git custody ref."""
import base64,gzip,hashlib,json,os,pathlib,signal,subprocess,time,zipfile,zlib

REPO='TrillionniumFoundation/hepta-runtime'
OBSERVER_HEAD='20f50d32ba4509e7a6250e2c8fbacaeb9579c438'
ORIGINAL_HEAD='6f91f697f1025281f428267b1a871d46bc71fdec'
RUN=47245863113
JOB=144748860717
ARTIFACT=15792517697
SIZE=10648065
SHA='4e09fc3595e92a437faee420825d349c049096100bccb2dee33bf2d77c5c1447'
LABEL='r8-common-pr-success'
BRANCH='evidence/hia-r8-common-pr-success-original-custody-20261204-a0c846c577cc-v1'
OUT=pathlib.Path(os.environ['RUNNER_TEMP'])/'hia-r8-common-pr-success-capsule-export'
START=time.monotonic_ns();DEADLINE=START+300_000_000_000
OUT.mkdir(mode=0o700,exist_ok=False)

def remaining():
 r=(DEADLINE-time.monotonic_ns())/1e9
 if r<=0:raise TimeoutError('fixed readback custody 300-second bound')
 return r
def alarm(*_):raise TimeoutError('fixed readback custody 300-second bound')
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def gitsha(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def api(path,value=None):
 argv=['gh','api','repos/'+REPO+'/'+path]
 body=None
 if value is not None:
  argv+=['--method','POST','--input','-'];body=json.dumps(value,separators=(',',':')).encode()
 raw=subprocess.check_output(argv,input=body,timeout=min(60,remaining()))
 return raw,json.loads(raw)
def dump(name,value):
 raw=(json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
 with (OUT/name).open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return raw
def blob(raw):
 text=raw.decode('ascii')
 _,v=api('git/blobs',{'content':text,'encoding':'utf-8'})
 assert v['sha']==gitsha(raw)
 _,fresh=api('git/blobs/'+v['sha'])
 assert fresh['encoding']=='base64' and base64.b64decode(fresh['content'])==raw
 return v['sha']

signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,remaining())
first_error=None;final={}
try:
 metadata={}
 for label,path in [('run','actions/runs/'+str(RUN)),('job','actions/jobs/'+str(JOB)),('artifact','actions/artifacts/'+str(ARTIFACT))]:
  raw,value=api(path);(OUT/(label+'.json')).write_bytes(raw);metadata[label]=value
 assert metadata['run']['id']==RUN and metadata['run']['head_sha']==OBSERVER_HEAD
 assert metadata['job']['id']==JOB and metadata['job']['run_id']==RUN and metadata['job']['status']=='completed' and metadata['job']['conclusion']=='success'
 a=metadata['artifact'];assert a['id']==ARTIFACT and a['size_in_bytes']==SIZE and a['digest']=='sha256:'+SHA and not a['expired']
 assert a['workflow_run']['id']==RUN and a['workflow_run']['head_sha']==OBSERVER_HEAD
 prior=subprocess.run(['gh','api','repos/'+REPO+'/git/ref/heads/'+BRANCH],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=min(60,remaining()))
 assert prior.returncode!=0 and b'404' in prior.stderr,'custody ref must be absent; no overwrite or force'
 archive=OUT/'original-readback.zip'
 with archive.open('xb') as f:
  subprocess.run(['gh','api','repos/'+REPO+'/actions/artifacts/'+str(ARTIFACT)+'/zip'],stdout=f,check=True,timeout=min(120,remaining()))
  f.flush();os.fsync(f.fileno())
 h=hashlib.sha256()
 with archive.open('rb') as f:
  while b:=f.read(1024*1024):remaining();h.update(b)
 assert archive.stat().st_size==SIZE and h.hexdigest()==SHA
 selected={};inventory=[];total=0
 with zipfile.ZipFile(archive) as z:
  infos=z.infolist();assert len(infos)==len({i.filename for i in infos});assert sum(i.file_size for i in infos)<=512*1024**2
  for i in infos:
   p=pathlib.PurePosixPath(i.filename);assert not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename
   save=i.filename in {'report.json',LABEL+'/report.json',LABEL+'/complete-capsule.json.gz'}
   parts=[];size=0;crc=0;dig=hashlib.sha256()
   with z.open(i) as f:
    while b:=f.read(1024*1024):
     remaining();size+=len(b);crc=zlib.crc32(b,crc);dig.update(b)
     if save:parts.append(b)
   assert size==i.file_size and (crc&0xffffffff)==i.CRC
   inventory.append({'name':i.filename,'bytes':size,'sha256':dig.hexdigest(),'crc32':'%08x'%(crc&0xffffffff),'mode':i.external_attr});total+=size
   if save:selected[i.filename]=b''.join(parts)
 assert set(selected)=={'report.json',LABEL+'/report.json',LABEL+'/complete-capsule.json.gz'}
 summary=json.loads(selected['report.json']);case=json.loads(selected[LABEL+'/report.json'])
 compressed=selected[LABEL+'/complete-capsule.json.gz'];assert len(compressed)<=12*1024**2
 decoded=gzip.decompress(compressed);assert len(decoded)<=192*1024**2
 assert pin(compressed)==summary['capsules'][LABEL]['gzip'] and pin(decoded)==summary['capsules'][LABEL]['decoded']
 capsule=json.loads(decoded);assert capsule['report']==case
 assert summary['passed'] is True and summary['artifact_code_executed'] is False and summary['native_gate_qualified_by_this_reader'] is False
 assert case['original']=={'label':LABEL,'run':47237870595,'job':144721536528,'artifact':15792662622,'bytes':1429105955,'sha256':'da70d91b1a4a8b2c3a03fec08f2edf756380c788ac5f2448f63f31683fa9b069','conclusion':'success'}
 assert case['head']==ORIGINAL_HEAD and case['all_members_complete_crc_and_sha256'] is True
 inv={r['name']:r for r in capsule['inventory']};assert len(inv)==len(capsule['inventory'])==case['members']
 original_members=capsule['original_complete_selected_members'];read=0
 for name,row in original_members.items():
  remaining();b=base64.b64decode(row['base64'],validate=True);read+=len(b)
  assert pin(b)==row['pin'] and len(b)==inv[name]['bytes'] and hashlib.sha256(b).hexdigest()==inv[name]['sha256']
  assert '%08x'%(zlib.crc32(b)&0xffffffff)==inv[name]['crc32']
 assert len(original_members)==case['selected_complete_members'] and read==case['selected_complete_bytes']
 chunks=[];entries=[]
 for off in range(0,len(compressed),512*1024):
  piece=compressed[off:off+512*1024];carrier=base64.b64encode(piece)+b'\n';assert len(carrier)<=700*1024
  path='r8-common-pr-success/capsule-%04d.base64'%len(chunks);sha=blob(carrier)
  entries.append({'path':path,'mode':'100644','type':'blob','sha':sha});chunks.append({'offset':off,'raw':pin(piece),'carrier':pin(carrier),'git_blob':sha,'path':path})
 index={'schema':'hepta.r8.original-success-capsule-custody.v1','secondary_original':{'run':RUN,'job':JOB,'artifact':ARTIFACT,'bytes':SIZE,'sha256':SHA,'head':OBSERVER_HEAD},'full_secondary_inventory':inventory,'secondary_decoded_bytes':total,'original':case,'whole_original_capsule':{'decoded':pin(decoded),'gzip':pin(compressed)},'chunks':chunks,'all_secondary_crc_sha':True,'all_selected_original_bytes_crc_sha':True,'product_code_executed':False,'native_gate_qualified_by_exporter':False,'original_result_reclassified':False,'budget_seconds':300}
 index_raw=dump('index.json',index);index_sha=blob(index_raw)
 entries.append({'path':'r8-common-pr-success/index.json','mode':'100644','type':'blob','sha':index_sha})
 for path,raw in [('r8-common-pr-success/readback-report.json',selected['report.json']),('r8-common-pr-success/original-case.json',selected[LABEL+'/report.json'])]:entries.append({'path':path,'mode':'100644','type':'blob','sha':blob(raw)})
 _,tree=api('git/trees',{'tree':entries})
 _,commit=api('git/commits',{'message':'Preserve complete successful R8 common PR original readback bytes\n\nData only. Original fixed artifact and all member pins remain authoritative. No program execution or reclassification.','tree':tree['sha'],'parents':[OBSERVER_HEAD]})
 _,ref=api('git/refs',{'ref':'refs/heads/'+BRANCH,'sha':commit['sha']})
 assert ref['object']['sha']==commit['sha']
 _,fresh=api('git/ref/heads/'+BRANCH);assert fresh['object']['sha']==commit['sha']
 final={'status':'COMPLETE_DATA_ONLY_CUSTODY','branch':BRANCH,'head':commit['sha'],'tree':tree['sha'],'index':{'git_blob':index_sha,**pin(index_raw)},'chunks':len(chunks),'original':case,'whole_original_capsule':index['whole_original_capsule'],'secondary_inventory_members':len(inventory),'elapsed_ns':time.monotonic_ns()-START,'budget_seconds':300,'product_code_executed':False,'native_gate_qualified':False}
 remaining()
except BaseException as e:
 first_error={'type':type(e).__name__,'message':str(e)};final={'status':'HOLD','error':first_error,'elapsed_ns':time.monotonic_ns()-START,'product_code_executed':False,'native_gate_qualified':False}
finally:
 try:
  dump('terminal.json',final);print('HIA_COMMON_SUCCESS_CUSTODY '+json.dumps(final,sort_keys=True),flush=True);remaining()
 except BaseException as e:
  first_error=first_error or {'type':type(e).__name__,'message':str(e)}
  dump('late-hold.json',{'status':'HOLD','error':first_error,'preserved_terminal':True})
 signal.setitimer(signal.ITIMER_REAL,0)
if first_error:raise SystemExit(1)
