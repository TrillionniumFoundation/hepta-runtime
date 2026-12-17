import hashlib,io,json,os,signal,stat,subprocess,sys,tarfile,time,urllib.request,urllib.parse
from pathlib import Path
ROOT=Path('/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v1')
START=time.monotonic()
def need(ok,label):
 if not ok:raise RuntimeError(label)
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def write(path,b,mode=0o600):
 with path.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
 os.chmod(path,mode)
 fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)
 return {'path':str(path),**pin(b)}
def alarm(*_):raise TimeoutError('tool restoration overall 200s limit')
signal.signal(signal.SIGALRM,alarm);signal.alarm(200)
source=sys.stdin.buffer.read(65537)
need(len(source)==4926 and hashlib.sha256(source).hexdigest()=='b8085089a6584ab90270040e876f41b043bc6d1080327f0a4e2ca20a3f40d230','original tools receipt identity')
original=json.loads(source)
need(original['complete'] is True and not original['errors'],'original tools complete')
need([x['source']['tool'] for x in original['assets']]==['cargo-nextest','rg'],'two exact original assets')
need(ROOT.parent.resolve(strict=True)==ROOT.parent and not ROOT.exists() and not ROOT.is_symlink(),'new isolated tools directory')
os.umask(0o077);ROOT.mkdir();(ROOT/'downloads').mkdir();(ROOT/'bin').mkdir()
write(ROOT/'TOOLS_RESULT.original.json',source)
result={'schema':'wsp22-p1-original-private-tools-recovery.v1','status':'RUNNING','complete':False,'source_tools_receipt':pin(source),'original_archive_sha256':'1bc970312b4628101a38cf55a033e071f274b5992fd1c149fedab2a590097b20','root':str(ROOT),'assets':[],'errors':[],'global_installation':False,'global_PATH_changed':False,'incumbent_tools_overwritten':False,'source_and_compile_target_changes':False,'tests_or_models_run':0,'full_CI_19_gate_pass_claimed':False,'bounded_request_count':2}
class Redirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):
  p=urllib.parse.urlsplit(newurl)
  need(p.scheme=='https' and p.hostname in {'github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'},'official publisher HTTPS redirect only')
  return super().redirect_request(req,fp,code,msg,headers,newurl)
opener=urllib.request.build_opener(Redirect())
try:
 for wanted in original['assets']:
  t0=time.monotonic();item={'tool':wanted['source']['tool'],'source':wanted['source'],'status':'STARTED'};result['assets'].append(item)
  url=wanted['source']['url'];parts=urllib.parse.urlsplit(url)
  need(parts.scheme=='https' and parts.hostname=='github.com' and not parts.query and not parts.fragment,'exact original official asset URL')
  filename=Path(parts.path).name;part=ROOT/'downloads'/(filename+'.part')
  h=hashlib.sha256();size=0
  with opener.open(urllib.request.Request(url,headers={'User-Agent':'HeptaRuntime exact CI tool recovery'}),timeout=45) as response:
   item['HTTP_status']=response.status
   need(response.status==200,'successful exact original asset response')
   item['final_download_hostname']=urllib.parse.urlsplit(response.geturl()).hostname
   with part.open('xb') as f:
    while True:
     b=response.read(65536)
     if not b:break
     size+=len(b);need(size<=wanted['archive']['bytes'],'archive extent cap')
     h.update(b);f.write(b)
    f.flush();os.fsync(f.fileno())
  item['archive_observed']={'path':str(part),'bytes':size,'sha256':h.hexdigest()}
  need(size==wanted['archive']['bytes'] and h.hexdigest()==wanted['archive']['sha256'],'complete original archive SHA')
  destination=ROOT/'downloads'/filename;need(not destination.exists(),'new archive target');part.rename(destination)
  item['archive']={'path':str(destination),'bytes':size,'sha256':h.hexdigest()}
  with tarfile.open(destination,'r:gz') as archive:
   members=archive.getmembers();need(len(members)==len(wanted['members']) and len(members)<=32,'exact original member count')
   observed=[{'name':m.name,'bytes':m.size,'mode':oct(m.mode),'regular':m.isfile()} for m in members]
   need(observed==wanted['members'],'exact original member metadata')
   need(all(not m.issym() and not m.islnk() and (m.isdir() or m.isfile()) and not Path(m.name).is_absolute() and '..' not in Path(m.name).parts for m in members),'regular bounded archive members')
   matches=[m for m in members if m.name==wanted['selected_member']]
   need(len(matches)==1 and matches[0].isfile() and matches[0].size==wanted['binary']['bytes'],'exact original executable member')
   with archive.extractfile(matches[0]) as f:body=f.read(wanted['binary']['bytes']+1)
  need(pin(body)=={k:wanted['binary'][k] for k in ('bytes','sha256')},'complete original executable SHA')
  name=wanted['source']['tool'];binary=ROOT/'bin'/name;item['binary']=write(binary,body,0o700)
  need(pin(binary.read_bytes())=={k:wanted['binary'][k] for k in ('bytes','sha256')},'published executable readback')
  if name=='cargo-nextest':
   argv=['/home/alex/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/cargo','nextest','--version']
  else:argv=[str(binary),'--version']
  env={k:os.environ[k] for k in ('HOME','USER','LOGNAME','LANG','LC_ALL') if k in os.environ}
  env['PATH']=str(ROOT/'bin')+':/home/alex/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:/usr/bin:/bin'
  proc=subprocess.run(argv,cwd=ROOT,env=env,capture_output=True,timeout=10)
  item['version']={'argv':argv,'returncode':proc.returncode,'stdout':write(ROOT/(name+'.version.stdout'),proc.stdout),'stderr':write(ROOT/(name+'.version.stderr'),proc.stderr),'stdout_text':proc.stdout.decode(),'stderr_text':proc.stderr.decode(),'one_child_environment_PATH_only':True}
  need(proc.returncode==0 and len(proc.stdout)<=4096 and len(proc.stderr)<=4096,'bounded version command')
  need(pin(proc.stdout)=={k:wanted['version_stdout'][k] for k in ('bytes','sha256')} and pin(proc.stderr)=={k:wanted['version_stderr'][k] for k in ('bytes','sha256')},'exact original tool version output')
  item['status']='EXACT_ORIGINAL_ARCHIVE_EXECUTABLE_AND_VERSION'
  item['wall_seconds']=time.monotonic()-t0
 result['complete']=True;result['status']='TWO_EXACT_PRIVATE_TOOLS_READY_NO_CI_RUN'
except BaseException as e:
 result['status']='FAILED_NO_RETRY';result['errors'].append({'type':type(e).__name__,'message':str(e)[:2000]})
finally:
 signal.alarm(0);result['wall_seconds']=time.monotonic()-START
 receipt=write(ROOT/'RESULTS.json',(json.dumps(result,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode())
 write(ROOT/'COMPLETE.json',(json.dumps({'schema':result['schema'],'status':result['status'],'complete':result['complete'],'result':receipt},sort_keys=True,separators=(',',':'))+'\n').encode())
 print(json.dumps({'status':result['status'],'complete':result['complete'],'result':receipt,'errors':result['errors']},sort_keys=True),flush=True)
sys.exit(0 if result['complete'] else 2)
