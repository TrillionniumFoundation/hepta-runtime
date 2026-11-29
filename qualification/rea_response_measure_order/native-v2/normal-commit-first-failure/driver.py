from pathlib import Path
import hashlib,json,os,stat,subprocess,time
R=Path('/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5');S=R/'source-public-file3';B=R/'rea-response-portable-proof-v1/normal-commit-v1';B.mkdir()
P=S/'qualification/rea_response_measure_order/native-v2'
start=time.monotonic()
def js(v):return(json.dumps(v,sort_keys=True,indent=2)+'\n').encode()
def save(n,b):
 p=B/n;assert not p.exists();p.write_bytes(b)
def git(*args,input=None):
 p=subprocess.run(['git','-C',str(S),*args],input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 if p.returncode:raise RuntimeError({'args':args,'rc':p.returncode,'stderr':p.stderr.decode(errors='replace')})
 return p.stdout
before_head=git('rev-parse','HEAD').decode().strip();assert before_head=='1556105955ccdc6e3c6827094df13ca03f9d1b4e',before_head
assert git('diff','--cached','--name-only','-z')==b''
registered=json.loads((P/'source-registration.json').read_bytes())
paths=sorted(set(registered)|{str(p.relative_to(S))for p in P.rglob('*')if p.is_file()})
for name,row in registered.items():
 p=S/name;b=p.read_bytes();assert len(b)==row['bytes']and hashlib.sha256(b).hexdigest()==row['sha256']and stat.S_IMODE(p.stat().st_mode)==0o644
verification=json.loads((P/'portable-readback.json').read_bytes());assert verification['passed']
def dirty():
 raw=git('status','--porcelain=v1','-z','--untracked-files=all');rows=raw.split(b'\0');out={};j=0
 while j<len(rows):
  line=rows[j];j+=1
  if not line:continue
  state=line[:2].decode();name=os.fsdecode(line[3:])
  assert 'R'not in state and 'C'not in state
  if name in paths:continue
  p=S/name
  if p.is_symlink():
   b=os.fsencode(os.readlink(p));kind='symlink';mode=stat.S_IMODE(p.lstat().st_mode)
  elif p.is_file():b=p.read_bytes();kind='file';mode=stat.S_IMODE(p.stat().st_mode)
  elif not p.exists():b=b'';kind='absent';mode=None
  else:raise AssertionError(name)
  out[name]={'state':state,'kind':kind,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'mode':mode}
 return out
before=dirty();save('other-work-before.json',js(before));save('selected-paths.json',js(paths))
git('add','--',*paths)
staged=sorted(os.fsdecode(x)for x in git('diff','--cached','--name-only','-z').split(b'\0')if x)
assert staged==paths,(len(staged),len(paths))
with (B/'commit.stdout').open('xb')as out,(B/'commit.stderr').open('xb')as err:
 p=subprocess.Popen(['git','-C',str(S),'commit','-m','Qualify immutable ELF response order and measurement with complete evidence'],stdin=subprocess.DEVNULL,stdout=out,stderr=err)
 rc=p.wait()
save('commit-wait.json',js({'returncode':rc,'seconds':time.monotonic()-start}))
assert rc==0,rc
head=git('rev-parse','HEAD').decode().strip();tree=git('rev-parse','HEAD^{tree}').decode().strip();parents=git('show','-s','--format=%P','HEAD').decode().strip().split()
assert parents==[before_head]
changed=sorted(os.fsdecode(x)for x in git('diff-tree','--no-commit-id','--name-only','-r','-z',head).split(b'\0')if x);assert changed==paths
for name in paths:
 p=S/name;assert stat.S_IMODE(p.stat().st_mode)==0o644
 expected=git('hash-object','--stdin',input=p.read_bytes()).decode().strip()
 actual=git('rev-parse',head+':'+name).decode().strip();assert actual==expected,name
after=dirty();save('other-work-after.json',js(after));assert after==before
assert git('diff','--cached','--name-only','-z')==b''
result={'passed':True,'head':head,'tree':tree,'parents':parents,'source_paths':len(registered),'proof_paths':len(paths)-len(registered),'paths':len(paths),'other_work_paths_preserved':len(before),'seconds':time.monotonic()-start,'published':False,'public_qualified':False,'whole_runtime_qualified':False}
save('terminal.json',js(result));print(json.dumps(result),flush=True)
