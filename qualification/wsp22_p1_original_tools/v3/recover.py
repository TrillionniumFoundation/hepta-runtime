import hashlib,io,json,os,signal,stat,subprocess,sys,tarfile,time,urllib.request,urllib.parse
from pathlib import Path
ROOT=Path('/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v3')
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
def alarm(*_):raise TimeoutError('tool restoration Range-v2 overall 350s limit')
signal.signal(signal.SIGALRM,alarm);signal.alarm(350)
source=sys.stdin.buffer.read(65537)
need(len(source)==4926 and hashlib.sha256(source).hexdigest()=='b8085089a6584ab90270040e876f41b043bc6d1080327f0a4e2ca20a3f40d230','original tools receipt identity')
original=json.loads(source)
need(original['complete'] is True and not original['errors'],'original tools complete')
need([x['source']['tool'] for x in original['assets']]==['cargo-nextest','rg'],'two exact original assets')
PARTS=[{"path":"/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v1/downloads/cargo-nextest-0.9.137-x86_64-unknown-linux-musl.tar.gz.part","bytes":3801088,"sha256":"68dd58578c9826d218dcc1b59f1b23f591c0b665cacd734197b3c09ad9ffcaba","prior_http_range_complete":False},{"bytes":1048576,"path":"/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v2/downloads/cargo-nextest-0.9.137-x86_64-unknown-linux-musl.tar.gz.range-3801088-4849663.partial","sha256":"c2fa07c71cfa6332641bfd37ddd164de023f925fb4cd82aea6eb2ac8b99dc170","prior_http_range_complete":True},{"bytes":1048576,"path":"/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v2/downloads/cargo-nextest-0.9.137-x86_64-unknown-linux-musl.tar.gz.range-4849664-5898239.partial","sha256":"209de850e6249dd3b603744363193e5dfab6a854de17a8e3680e459cefeeece3","prior_http_range_complete":True},{"bytes":1048576,"path":"/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v2/downloads/cargo-nextest-0.9.137-x86_64-unknown-linux-musl.tar.gz.range-5898240-6946815.partial","sha256":"0ec039221b790c9b207876d1f21d216ac190e75fddd71dd7670907b5769896f0","prior_http_range_complete":True},{"bytes":1048576,"path":"/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v2/downloads/cargo-nextest-0.9.137-x86_64-unknown-linux-musl.tar.gz.range-6946816-7995391.partial","sha256":"cc915c2e6111bc24e2a5ab5266cc766f616cdb436adf00bd86c56496ecd017ff","prior_http_range_complete":True},{"path":"/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v2/downloads/cargo-nextest-0.9.137-x86_64-unknown-linux-musl.tar.gz.range-7995392-9043967.partial","bytes":917504,"sha256":"0329a590f4a7e2c36cbe3a8f2b24caac94545678fffb48d9500772fc4c33fe4b","prior_http_range_complete":False}]
prior=Path('/home/alex/wsp22-p1-original-tools-ef7f2d66edc9-v2/RESULTS.json').read_bytes()
need(pin(prior)=={'bytes':4236,'sha256':'ce701bdb71d89b7a3b5e49ddd791d0ef6b11c867e38e394c3657916899eb4766'},'preserved terminal Range-v2 failure')
prefix_parts=[]
for item in PARTS:
 p=Path(item['path']);need(not p.is_symlink() and p.resolve(strict=True)==p,'original piece regular path')
 with p.open('rb') as f:
  before=os.fstat(f.fileno());body=f.read(item['bytes']+1);after=os.fstat(f.fileno())
 need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==1000,'original piece owner')
 need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'stable original piece read')
 need(pin(body)=={k:item[k] for k in ('bytes','sha256')},'exact preserved complete or partial bytes')
 prefix_parts.append(body)
prefix=b''.join(prefix_parts)
need(len(prefix)==8912896,'exact longest received contiguous prefix')
PREFIX_ID={**pin(prefix),'pieces':PARTS,'whole_archive_trusted':False,'last_piece_is_incomplete_previous_range':True}
need(ROOT.parent.resolve(strict=True)==ROOT.parent and not ROOT.exists() and not ROOT.is_symlink(),'new isolated tools directory')
os.umask(0o077);ROOT.mkdir();(ROOT/'downloads').mkdir();(ROOT/'bin').mkdir()
write(ROOT/'TOOLS_RESULT.original.json',source)
result={'schema':'wsp22-p1-original-private-tools-recovery.v3','status':'RUNNING','complete':False,'source_tools_receipt':pin(source),'original_archive_sha256':'1bc970312b4628101a38cf55a033e071f274b5992fd1c149fedab2a590097b20','root':str(ROOT),'assets':[],'errors':[],'global_installation':False,'global_PATH_changed':False,'incumbent_tools_overwritten':False,'source_and_compile_target_changes':False,'tests_or_models_run':0,'full_CI_19_gate_pass_claimed':False,'bounded_source_asset_count':2,'maximum_range_requests':9,'range_requests_started':5,'range_requests_started_this_attempt':0,'preserved_range_v2_job':'1a283077b9a-774e-ff9','preserved_range_v2_result_sha256':'ce701bdb71d89b7a3b5e49ddd791d0ef6b11c867e38e394c3657916899eb4766','original_partial':PREFIX_ID,'preserved_failure_job':'1a282fbe40c-774e-f02','preserved_cache_failure_offset':4849664,'transport':'same original URL exact 206 ranges; no request retries'}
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
  filename=Path(parts.path).name;total=wanted['archive']['bytes'];offset=len(prefix) if wanted['source']['tool']=='cargo-nextest' else 0
  item['ranges']=[];item['prefix_bytes']=offset
  while offset<total:
   end=min(total,offset+1048576)-1;expected=end-offset+1
   result['range_requests_started']+=1;result['range_requests_started_this_attempt']+=1;need(result['range_requests_started']<=9 and result['range_requests_started_this_attempt']<=4,'cumulative nine range requests; four remaining')
   row={'start':offset,'end_inclusive':end,'total_bytes':total,'expected_bytes':expected,'status':'STARTED'}
   item['ranges'].append(row)
   headers={'User-Agent':'HeptaRuntime exact CI tool recovery','Accept-Encoding':'identity','Range':f'bytes={offset}-{end}'}
   fragment=ROOT/'downloads'/(filename+f'.range-{offset}-{end}.partial')
   h=hashlib.sha256();size=0
   with opener.open(urllib.request.Request(url,headers=headers),timeout=45) as response:
    row.update(HTTP_status=response.status,Content_Range=response.headers.get('Content-Range'),Content_Length=response.headers.get('Content-Length'),final_download_hostname=urllib.parse.urlsplit(response.geturl()).hostname)
    need(response.status==206 and row['Content_Range']==f'bytes {offset}-{end}/{total}','exact successful source Content-Range')
    need(response.headers.get('Content-Encoding','identity')=='identity','unencoded archive byte ranges')
    need(row['Content_Length'] is None or row['Content_Length']==str(expected),'exact Content-Length when supplied')
    with fragment.open('xb') as f:
     while True:
      b=response.read(min(65536,expected-size+1))
      if not b:break
      size+=len(b);row['received_bytes']=size
      need(size<=expected,'exact range extent cap')
      h.update(b);f.write(b)
     f.flush();os.fsync(f.fileno())
   need(size==expected,'complete exact range')
   row.update(status='COMPLETE_RANGE',fragment={'path':str(fragment),'bytes':size,'sha256':h.hexdigest()})
   write(ROOT/f'RANGE_{result["range_requests_started"]:02}.json',(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode())
   offset=end+1
  destination=ROOT/'downloads'/filename;h=hashlib.sha256();size=0
  with destination.open('xb') as f:
   if item['prefix_bytes']:
    f.write(prefix);h.update(prefix);size+=len(prefix)
   for row in item['ranges']:
    fragment=Path(row['fragment']['path']);body=fragment.read_bytes()
    need(pin(body)=={k:row['fragment'][k] for k in ('bytes','sha256')},'complete fragment readback')
    f.write(body);h.update(body);size+=len(body)
   f.flush();os.fsync(f.fileno())
  item['archive_observed']={'path':str(destination),'bytes':size,'sha256':h.hexdigest()}
  need(size==total and h.hexdigest()==wanted['archive']['sha256'],'whole original archive SHA after partial and ranges')
  item['archive']=dict(item['archive_observed'])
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
