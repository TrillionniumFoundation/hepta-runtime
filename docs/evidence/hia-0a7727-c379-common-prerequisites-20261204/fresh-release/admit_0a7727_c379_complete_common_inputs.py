"""Admit complete exact-source, private observer environment, and fresh release."""
from pathlib import Path
from hashlib import sha256,sha1
import importlib.metadata,importlib.util,json,os,stat,subprocess,sys,time,traceback,types
ROOT=Path('/home/qq/HeptaRuntimeTasks/hia-common-0a7727-c379-original-campaign-20261204-b1359-v1')
OUT=ROOT/'admission-v1';R=ROOT/'runtime';H=ROOT/'hepta';V=ROOT/'venv'
BASE=Path('/home/qq/HeptaRuntimeTasks/hia-D5-original-verified-kernels-20261203-2c4ada-v1/managed-python/cpython-3.12.14-linux-x86_64-gnu')
RHEAD='0a7727ea05da105dc13269b87c437d8f38c682f3';RTREE='73517c4b4313dad8d7eece4bd9d3463026717e01'
HHEAD='c3796719e1a57028d33ae3de28a67a39c14466d1';HTREE='b12552eafd58fa5fe742761ad9228889cde56f2c'
os.umask(0o077);OUT.mkdir(mode=0o700)
start=time.monotonic_ns()
ENV={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','TMPDIR':str(ROOT/'tmp'),'PYTHONDONTWRITEBYTECODE':'1','GIT_OPTIONAL_LOCKS':'0','GIT_NO_LAZY_FETCH':'1','GIT_TERMINAL_PROMPT':'0'}
report={'schema':'hepta.runtime.0a7727-c379-complete-common-input-admission.v1','passed':False,'source_only_preparation':True,'native_product_calls':0,'model_calls':0,'common_started':False,'whole_campaign_qualified':False,'original_step_seconds':19800,'original_job_seconds':21600}
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def blob(raw):return sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def capture(p,limit=1<<30):
 assert p.is_absolute() and p.parent.resolve(strict=True)==p.parent
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
 try:
  s=os.fstat(fd);assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid in (0,os.geteuid()) and not s.st_mode&0o022 and 0<=s.st_size<=limit,str(p)
  parts=[]
  while raw:=os.read(fd,1048576):parts.append(raw)
  raw=b''.join(parts)
  assert len(raw)==s.st_size and stamp(s)==stamp(os.fstat(fd))==stamp(p.lstat()),str(p)
  return raw,stamp(s)
 finally:os.close(fd)
def write(p,raw):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
 try:
  at=0
  while at<len(raw):at+=os.write(fd,raw[at:])
  os.fsync(fd)
 finally:os.close(fd)
 assert capture(p,len(raw))[0]==raw
def save_document(name,value):
 raw=json.dumps(value,indent=2,sort_keys=True,allow_nan=False).encode()+b'\n'
 write(OUT/name,raw);return {'path':str(OUT/name),**pin(raw)}
def git(root,args):
 p=subprocess.run(['/usr/bin/git','--no-replace-objects','-C',str(root),*args],capture_output=True,timeout=30,env=ENV)
 assert p.returncode==0 and p.stderr==b'',(str(root),args,p.returncode,p.stderr[-2048:])
 return p.stdout
def source_spec(root,head,tree):
 assert git(root,['rev-parse','HEAD']).decode().strip()==head and git(root,['rev-parse','HEAD^{tree}']).decode().strip()==tree
 raw_commit=git(root,['cat-file','commit',head])
 assert sha1(b'commit '+str(len(raw_commit)).encode()+b'\0'+raw_commit).hexdigest()==head
 assert raw_commit.startswith(('tree '+tree+'\n').encode())
 raw=git(root,['ls-tree','-r','-z','--full-tree',head])
 rows={}
 for row in raw.split(b'\0'):
  if not row:continue
  header,name=row.split(b'\t',1);mode,kind,digest=header.decode().split()
  name=name.decode('utf-8');assert kind=='blob' and mode in ('100644','100755') and name not in rows
  assert not any(part in ('','.','..','.git','__pycache__') for part in Path(name).parts) and not name.endswith(('.pyc','.pyo'))
  rows[name]={'git_mode':mode,'git_blob':digest}
 assert rows and git(root,['status','--porcelain=v1','--untracked-files=all'])==b''
 write(OUT/(root.name+'-commit.raw'),raw_commit);write(OUT/(root.name+'-ls-tree.raw'),raw)
 return rows,{'commit':head,'tree':tree,'commit_bytes':pin(raw_commit),'ls_tree':pin(raw),'files':len(rows)}
def snapshot(root,expected=None,allow_links=False):
 files={};directories={};links={}
 assert root.resolve(strict=True)==root
 for current,dirnames,filenames in os.walk(root,topdown=True,followlinks=False):
  path=Path(current);relative=path.relative_to(root).as_posix()
  info=path.lstat();assert stat.S_ISDIR(info.st_mode) and info.st_uid in (0,os.geteuid()) and not info.st_mode&0o022
  allnames=sorted(dirnames+filenames)
  if path==root and expected is not None:
   assert '.git' in allnames and (root/'.git').is_dir() and not (root/'.git').is_symlink()
   allnames.remove('.git');dirnames.remove('.git')
  directories[relative]={'physical':stamp(info),'names':allnames}
  for name in list(dirnames):
   child=path/name
   if child.is_symlink():dirnames.remove(name);filenames.append(name)
  for name in sorted(filenames):
   child=path/name;key=child.relative_to(root).as_posix();s=child.lstat()
   if stat.S_ISLNK(s.st_mode):
    assert allow_links and expected is None and s.st_uid==os.geteuid()
    target=os.readlink(child);resolved=child.resolve(strict=True)
    assert resolved.is_relative_to(V) or resolved.is_relative_to(BASE),(str(child),str(resolved))
    assert stamp(child.lstat())==stamp(s) and os.readlink(child)==target
    links[key]={'target':target,'resolved':str(resolved),'physical':stamp(s)}
   else:
    raw,physical=capture(child)
    row={**pin(raw),'mode':stat.S_IMODE(physical[2]),'physical':physical}
    if expected is not None:
     assert key in expected,key
     assert row['mode']==int(expected[key]['git_mode'],8)&0o777 and blob(raw)==expected[key]['git_blob'],key
     row.update(expected[key])
    files[key]=row
  assert sorted(p.name for p in path.iterdir() if not (path==root and expected is not None and p.name=='.git'))==allnames,str(path)
  assert stamp(path.lstat())==directories[relative]['physical'],str(path)
 if expected is not None:assert set(files)==set(expected) and not links
 return {'root':str(root),'files':files,'directories':directories,'symlinks':links}
def captured(name,path,expected_blob):
 raw,physical=capture(path,1<<20);assert blob(raw)==expected_blob
 module=types.ModuleType(name);module.__file__=str(path);sys.modules[name]=module
 exec(compile(raw,str(path),'exec'),module.__dict__)
 return module,{'path':str(path),**pin(raw),'git_blob':expected_blob,'physical':physical},raw
try:
 own,own_physical=capture(Path(__file__),65536);report['reader']={'path':str(Path(__file__)),**pin(own),'physical':own_physical}
 prep_raw,prep_physical=capture(ROOT/'preparation-v1/REPORT.json',65536)
 assert pin(prep_raw)=={'bytes':26649,'sha256':'e02942e2f7c360b524a5909e020704146b16520d6f2ce6b95abf00db54fa4b41'}
 prep=json.loads(prep_raw);assert prep['passed'] and prep['common_started'] is False
 assert sys.version.split()[0]=='3.12.14' and Path(sys.executable)==V/'bin/python'
 rmap,rid=source_spec(R,RHEAD,RTREE);hmap,hid=source_spec(H,HHEAD,HTREE)
 runtime_before=snapshot(R,rmap);hepta_before=snapshot(H,hmap)
 report['sources']={'runtime':rid,'hepta':hid}
 report['complete_source_inventory']=save_document('SOURCE-INVENTORY.json',{'runtime':runtime_before,'hepta':hepta_before})
 rust,rust_pin,rust_raw=captured('d749_admission_rust',R/'tests/hia_current_rust_native_acceptance.py','3beba23c8c7ad53cf089916573ff60010911c9b8')
 public,public_pin,public_raw=captured('d749_admission_public',R/'tests/hia_installed_public_jobs_integration.py','75923cb00c543307dc090f1e620f9069ee984e0c')
 outer,outer_pin,outer_raw=captured('d749_admission_outer',R/'tests/hia_current_rust_native_campaign.py','fb2d888e302ff28d2c5102ccaa568c476c1df975')
 original_inventory={name:rust.checkout_inventory(path,head,public.ordinary) for name,path,head in [('runtime',R,RHEAD),('hepta',H,HHEAD)]}
 assert set(original_inventory['runtime'])==set(rmap) and set(original_inventory['hepta'])==set(hmap)
 report['original_source_inventory']=save_document('ORIGINAL-SOURCE-INVENTORY.json',original_inventory)
 manifest_raw=public.ordinary(ROOT/'release-input/manifest.json',16<<20)
 archive_raw=public.ordinary(ROOT/'release-input/hepta-runtime-release.tar.gz',512<<20)
 assert pin(manifest_raw)=={'bytes':21401,'sha256':'b262d1f080c93538d78eabed74d2a4453524ac227bbd53692393f07527102fff'}
 assert pin(archive_raw)=={'bytes':11039262,'sha256':'3bc868433bed11ae9535edfe57064bcfebfb29c032a77a59bac8e1079f533cf1'}
 manifest=rust.strict_json(manifest_raw)
 deploy=[name for name in rmap if name.startswith('deploy/')]
 assert len(deploy)==114
 release_files=rust.private_rust_release(manifest,{'commit':RHEAD,'tree':RTREE},pin(public.ordinary(R/'Cargo.lock',16<<20))['sha256'],deploy)
 release_manifest,extracted=outer.unpack_release(archive_raw,manifest_raw,release_files,OUT/'admitted-release')
 release_before=outer.release_inventory(OUT/'admitted-release',extracted,public.ordinary)
 for name in deploy:
  actual=public.ordinary(release_manifest.parent/name,512<<20,mode=int(rmap[name]['git_mode'],8)&0o777)
  assert actual==public.ordinary(R/name,512<<20) and blob(actual)==rmap[name]['git_blob']
 report['private_release']={'archive':pin(archive_raw),'manifest':pin(manifest_raw),'original_private_rust_release_called':True,'original_unpack_release_called':True,'all_114_deploy_full_bytes_modes_match':True,'inventory':release_before}
 current,current_pin,current_raw=captured('current_source_environment_reader',R/'tests/hia_current_native_campaign.py','0d7d115862eadc5b8a17823a7c40a55245439494')
 selector_raw=capture(R/'.github/hia-current-native-candidate.json',65536)[0]
 selected=current.candidate(current.read_json(selector_raw))
 assert selected['commit']==HHEAD and selected['tree']==HTREE
 report['catalogs']=current.catalogs(selected,capture(H/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json')[0],capture(R/'src/mcp/hia_tool_catalog.json')[0],capture(R/'deploy/contracts/hepta-hia-agent-native-v1.json')[0])
 report['selector']={**pin(selector_raw),'selection':selected}
 report['original_readers']={'rust':rust_pin,'public':public_pin,'outer':outer_pin,'current':current_pin}
 env_before={name:snapshot(path,allow_links=True) for name,path in [('venv',V),('base',BASE)]}
 wheels_before=snapshot(ROOT/'wheelhouse')
 preparation_before=snapshot(ROOT/'preparation-v1')
 report['complete_observer_environment']=save_document('ENVIRONMENT-INVENTORY.json',{'environment':env_before,'wheelhouse':wheels_before,'preparation':preparation_before})
 assert pin(capture(V/'bin/python',64<<20)[0])=={'bytes':30976376,'sha256':'5ebcd7993f0e40cb4b16e15d2c4c3c343ecad419966299b8e8f6f9e6a36bf779'}
 versions={n:importlib.metadata.version(n) for n in ['z3-solver','jsonschema','setuptools','wheel']}
 assert versions=={'z3-solver':'4.15.4.0','jsonschema':'4.26.0','setuptools':'78.1.1','wheel':'0.46.3'}
 report['actual_versions']=versions
 report['actual_python']={'version':sys.version,'executable':sys.executable,'prefix':sys.prefix,'base_prefix':sys.base_prefix}
 assert snapshot(R,rmap)==runtime_before and snapshot(H,hmap)==hepta_before
 assert {name:snapshot(path,allow_links=True) for name,path in [('venv',V),('base',BASE)]}==env_before
 assert snapshot(ROOT/'wheelhouse')==wheels_before and snapshot(ROOT/'preparation-v1')==preparation_before
 assert outer.release_inventory(OUT/'admitted-release',extracted,public.ordinary)==release_before
 assert public.ordinary(ROOT/'release-input/manifest.json',16<<20)==manifest_raw and public.ordinary(ROOT/'release-input/hepta-runtime-release.tar.gz',512<<20)==archive_raw
 assert capture(ROOT/'preparation-v1/REPORT.json',65536)==(prep_raw,prep_physical)
 assert capture(Path(__file__),65536)==(own,own_physical)
 assert all(capture(Path(value['path']))[0]==raw for value,raw in [(rust_pin,rust_raw),(public_pin,public_raw),(outer_pin,outer_raw),(current_pin,current_raw)])
 assert git(R,['rev-parse','HEAD']).decode().strip()==RHEAD and git(H,['rev-parse','HEAD']).decode().strip()==HHEAD
 assert git(R,['status','--porcelain=v1','--untracked-files=all'])==b'' and git(H,['status','--porcelain=v1','--untracked-files=all'])==b''
 report['complete_terminal_full_bytes_modes_names_physical_reread']=True
 argv=[str(V/'bin/python'),'-I','-B',str(R/'tests/hia_current_rust_native_campaign.py'),'--runtime-source',str(R),'--hepta',str(H),'--expected-runtime-source',RHEAD,'--expected-hepta-source',HHEAD,'--runtime-release-archive',str(ROOT/'release-input/hepta-runtime-release.tar.gz'),'--runtime-release-manifest',str(ROOT/'release-input/manifest.json'),'--runtime-release-archive-sha256',pin(archive_raw)['sha256'],'--runtime-release-manifest-sha256',pin(manifest_raw)['sha256'],'--output',str(ROOT/'campaign'),'--ssh-target','hia-common-ai395-loopback-v1']
 assert not (ROOT/'campaign').exists()
 report['common_command']={'argv':argv,'cwd':str(R),'env':ENV,'original_step_seconds':19800,'original_job_seconds':21600,'no_extra_cpu_quota_or_memory_limit_requested':True}
 report['passed']=True
except BaseException:report['error']=traceback.format_exc()
report['elapsed_ns']=time.monotonic_ns()-start
entry=save_document('REPORT.json',report)
print(json.dumps({'passed':report['passed'],'report':entry,'common_started':False},sort_keys=True),flush=True)
raise SystemExit(0 if report['passed'] else 1)
