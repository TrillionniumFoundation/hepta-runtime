import base64,hashlib,io,json,os,resource,signal,stat,sys,zipfile
from pathlib import Path
ROOT=Path('/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2')
ADMISSION={'bytes':8618,'sha256':'0d1a1fdba8eedde7917faede82e8a1fd2525113ac15f1248f1d0f0ccf6675c61'}
resource.setrlimit(resource.RLIMIT_CPU,(20,30));resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912));resource.setrlimit(resource.RLIMIT_FSIZE,(2097152,2097152));resource.setrlimit(resource.RLIMIT_CORE,(0,0));signal.alarm(40);os.umask(0o077)
def need(x,s):
 if not x:raise RuntimeError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(b):return {'bytes':len(b),'sha256':sha(b)}
def unique(pairs):
 d={}
 for k,v in pairs:
  need(k not in d,'duplicate JSON');d[k]=v
 return d
def real_private_dir(path):
 m=path.lstat();need(path.resolve(strict=True)==path and stat.S_ISDIR(m.st_mode) and m.st_uid==os.geteuid() and stat.S_IMODE(m.st_mode)==0o700,'private real staging directory')
raw=sys.stdin.buffer.read(262145);need(len(raw)<=262144 and len(sys.argv)==2 and sha(raw)==sys.argv[1],'complete fixed staging payload')
p=json.loads(raw,object_pairs_hook=unique);need(p['schema']=='wsp-source-full-CI-control-stage.v2' and p['root']==str(ROOT),'fixed prepared root')
need(os.uname().nodename=='ai395' and os.geteuid()==1000 and os.environ.get('HOME')=='/home/qq','fixed staging host and owner')
real_private_dir(ROOT)
need(ROOT.parent.resolve(strict=True)==ROOT.parent,'real owned root parent')
controls=ROOT/'controls';need(not controls.exists() and not controls.is_symlink(),'create-only controls namespace')
source=ROOT/'source';need(source.is_dir() and source.resolve(strict=True)==source,'already prepared source')
need(not (source/'target').exists() and not (source/'target').is_symlink() and not (ROOT/'qualification_attempt_v1').exists() and not (ROOT/'qualification_attempt_v1').is_symlink(),'not started CI; no reused build target')
admission=ROOT/'source_prepare_attempt_v1/RESULTS.json';m=admission.lstat()
need(admission.resolve(strict=True)==admission and stat.S_ISREG(m.st_mode) and m.st_uid==os.geteuid() and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600 and m.st_size==ADMISSION['bytes'],'original preparation receipt metadata')
admission_raw=admission.read_bytes();need(pin(admission_raw)==ADMISSION,'actual complete source preparation receipt')
a=json.loads(admission_raw,object_pairs_hook=unique);need(a['complete'] is True and a['all_descendants_reaped'] is True and a['errors']==[] and a['finish_errors']==[],'successful preparation; not CI admission')
archive=base64.b64decode(p['archive']['base64'],validate=True);need(pin(archive)=={k:p['archive'][k] for k in ('bytes','sha256')} and len(archive)<=131072,'bounded archive pin')
with zipfile.ZipFile(io.BytesIO(archive)) as z:
 names=z.namelist();need(len(names)==len(set(names))==25,'complete 24 controls and seal')
 sealraw=z.read('SEAL.json');need(pin(sealraw)==p['seal'],'source seal pin');seal=json.loads(sealraw,object_pairs_hook=unique)
 need(seal['schema']=='wsp-source-full-CI-controls.v2' and set(names)==set(seal['files'])|{'SEAL.json'},'complete controls')
 rows=[];total=0
 for name in names:
  path=Path(name);need(name and not path.is_absolute() and all(c not in ('.','..','') for c in path.parts),'relative control name')
  info=z.getinfo(name);need(info.file_size<=65536 and not info.is_dir() and stat.S_ISREG(info.external_attr>>16),'small regular control')
  data=z.read(name);total+=len(data);need(total<=262144,'total controls cap')
  need(pin(data)==(p['seal'] if name=='SEAL.json' else seal['files'][name]),'whole control identity')
  rows.append((path,data))
 controls.mkdir(mode=0o700)
 for path,data in rows:
  target=controls/path;target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
  with target.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
 for path in [controls/'steps',controls,ROOT,ROOT.parent]:
  fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
need(pin(admission.read_bytes())==ADMISSION,'preparation receipt remains unchanged')
print(json.dumps({'status':'SOURCE_CI_CONTROLS_STAGED_NOT_EXECUTED','root':str(ROOT),'seal':p['seal'],'files':len(rows),'source_preparation':ADMISSION,'original_gate_admission_claimed':False,'native_calls':0,'model_calls':0,'old_files_written':False},sort_keys=True))
