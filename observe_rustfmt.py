"""Standard Rust formatting on the exact slot-observation source; no tests or Worker."""
from pathlib import Path
import hashlib,json,os,signal,stat,subprocess,sys,time,traceback
SOURCE=Path(os.environ['SLOT_RUNTIME_SOURCE']).resolve(strict=True)
OUT=Path(os.environ['SLOT_FORMAT_OUT']).absolute()
HEAD='3e4122895bb35f4453707aabde9576728232521a'
TREE='5b8598fed7ada505ff61d764a7dcdb8adf2040a1'
COUNT=9753
TOTAL=407153214
FILES=(
 'src/mcp/hia_contract.rs',
 'src/mcp/hia_contract_retained_tests.rs',
 'src/mcp/hia_contract_tests.rs',
 'src/mcp/hia_provider.rs',
 'src/mcp/hia_provider_tests.rs',
 'src/mcp/server.rs',
)


def pin(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
  'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def save(path,value):
 path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

def stamp(s):
 return {'mode':stat.S_IMODE(s.st_mode),'inode':s.st_ino,'device':s.st_dev,
         'mtime_ns':s.st_mtime_ns,'ctime_ns':s.st_ctime_ns,'nlink':s.st_nlink}

def snapshot():
 files,errors={},{}
 def directory_error(error):
  errors[str(error.filename)]=repr(error)
 for directory,dirs,names in os.walk(SOURCE,followlinks=False,onerror=directory_error):
  if Path(directory)==SOURCE and '.git' in dirs:dirs.remove('.git')
  for name in list(dirs):
   path=Path(directory)/name;rel=path.relative_to(SOURCE).as_posix()
   try:assert stat.S_ISDIR(path.lstat().st_mode),'non-directory source member'
   except BaseException:
    errors[rel]=traceback.format_exc();dirs.remove(name)
  for name in sorted(names):
   path=Path(directory)/name;rel=path.relative_to(SOURCE).as_posix()
   try:
    before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink==1,rel
    raw=path.read_bytes();after=path.lstat()
    assert stamp(before)==stamp(after) and len(raw)==before.st_size,rel
    files[rel]={**pin(raw),**stamp(before)}
   except BaseException:errors[rel]=traceback.format_exc()
 return {'files':files,'errors':errors}

def capture(name):
 observed=snapshot();save(OUT/name,observed)
 assert not observed['errors'],'physical source snapshot recorded path errors'
 return observed['files']

def changed(before,after):
 return sorted(name for name in before.keys()|after.keys() if before.get(name)!=after.get(name))

def run(label,argv,timeout):
 directory=OUT/label;directory.mkdir()
 start=time.monotonic_ns();process=None;timed_out=False;exception=None
 cleanup_errors=[];cleanup=[];residual_after_root_wait=False;group_present=None
 def group_exists():
  if process is None:return None
  try:os.killpg(process.pid,0);return True
  except ProcessLookupError:return False
  except BaseException:
   cleanup_errors.append(traceback.format_exc());return None
 def clean_group(sig,grace):
  cleanup.append({'signal':sig,'grace_seconds':grace})
  try:os.killpg(process.pid,sig)
  except ProcessLookupError:pass
  except BaseException:cleanup_errors.append(traceback.format_exc())
  deadline=time.monotonic()+grace
  while time.monotonic()<deadline:
   try:process.poll()
   except BaseException:cleanup_errors.append(traceback.format_exc())
   present=group_exists()
   if present is False and process.poll() is not None:return
   time.sleep(min(0.02,max(0,deadline-time.monotonic())))
 env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1',PYTHONHASHSEED='0')
 with (directory/'stdout').open('wb') as stdout,(directory/'stderr').open('wb') as stderr:
  try:
   process=subprocess.Popen(argv,cwd=SOURCE,env=env,stdin=subprocess.DEVNULL,
      stdout=stdout,stderr=stderr,start_new_session=True)
   try:process.wait(timeout=timeout)
   except subprocess.TimeoutExpired:timed_out=True
   residual_after_root_wait=group_exists() is not False
  except BaseException:exception=traceback.format_exc()
  finally:
   if process is not None:
    try:
     if process.poll() is None or group_exists() is not False:
      clean_group(signal.SIGTERM,3)
      if process.poll() is None or group_exists() is not False:
       clean_group(signal.SIGKILL,3)
     process.poll();group_present=group_exists()
    except BaseException:cleanup_errors.append(traceback.format_exc())
 rc=process.returncode if process is not None else None
 reaped=process is not None and rc is not None
 row={'argv':argv,'cwd':str(SOURCE),'wall_ns':time.monotonic_ns()-start,
      'timeout_seconds':timeout,'cleanup_grace_seconds':[3,3],
      'returncode':rc,'timed_out':timed_out,'exception':exception,
      'cleanup':cleanup,'cleanup_errors':cleanup_errors,
      'root_process_reaped':reaped,
      'residual_process_group_after_root_wait':residual_after_root_wait,
      'process_group_present_after_cleanup':group_present,
      'historical_descendant_inventory_complete':False,
      'stdout':pin((directory/'stdout').read_bytes()),'stderr':pin((directory/'stderr').read_bytes())}
 row['successful']=(rc==0 and reaped and not timed_out and exception is None
       and not cleanup_errors and not residual_after_root_wait and group_present is False)
 save(directory/'RESULT.json',row);return row

def git(*args):
 result=subprocess.run(['git',*args],cwd=SOURCE,stdin=subprocess.DEVNULL,
  capture_output=True,check=True,timeout=15)
 return result.stdout

def merkle(files):
 root={}
 for name,row in files.items():
  current=root;parts=name.split('/')
  for part in parts[:-1]:current=current.setdefault(part,{})
  assert parts[-1] not in current,name
  current[parts[-1]]=(format(row['mode']|0o100000,'o'),row['git_blob'])
 def tree(node):
  records=[]
  for name,value in node.items():
   directory=isinstance(value,dict)
   mode,digest=('40000',tree(value)) if directory else value
   records.append(((name+('/' if directory else '')).encode(),
     mode.encode()+b' '+name.encode()+b'\0'+bytes.fromhex(digest)))
  body=b''.join(value for _,value in sorted(records))
  return hashlib.sha1(b'tree '+str(len(body)).encode()+b'\0'+body).hexdigest()
 return tree(root)

def git_identity():
 head,tree=git('rev-parse','HEAD','HEAD^{tree}').decode().splitlines()
 index=Path(git('rev-parse','--git-path','index').decode().strip())
 if not index.is_absolute():index=SOURCE/index
 return {'head':head,'tree':tree,'index':pin(index.read_bytes())}

def retain_files(label):
 rows={}
 for name in FILES:
  raw=(SOURCE/name).read_bytes();target=OUT/label/name
  target.parent.mkdir(parents=True,exist_ok=True)
  target.write_bytes(raw);target.chmod(0o644)
  assert target.read_bytes()==raw,name
  rows[name]=pin(raw)
 return rows

def main():
 OUT.mkdir(parents=True,exist_ok=False)
 report={'schema':'hepta.runtime.slot-status-standard-rustfmt.v1',
  'source_head':HEAD,'source_tree':TREE,'python':sys.version,'status':'RUNNING',
  'commands':{},'rust_compilation_executed':False,'tests_executed':False,
  'native_or_worker_executed':False,'source_output_is_qualification':False}
 started=time.monotonic_ns();before=None
 try:
  identity=git_identity();report['git_before']=identity
  assert (identity['head'],identity['tree'])==(HEAD,TREE),identity
  assert git('status','--porcelain')==b'','source checkout is not initially clean'
  before=capture('BEFORE.json')
  assert len(before)==COUNT and sum(x['bytes'] for x in before.values())==TOTAL
  assert merkle(before)==TREE
  report['input_files']=retain_files('inputs')
  configuration=(SOURCE/'rustfmt.toml').read_bytes()
  assert configuration==b'hard_tabs = true\n','original formatter configuration changed'
  report['rustfmt_configuration']=pin(configuration)
  tools={}
  for name in ('rustfmt','cargo','rustc'):
   result=subprocess.run(['rustup','which','--toolchain','1.95.0',name],
    stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=10)
   path=Path(result.stdout.decode().strip()).resolve(strict=True)
   tools[name]={'path':str(path),'pin':pin(path.read_bytes())}
   (OUT/(name+'-path.stdout')).write_bytes(result.stdout)
   (OUT/(name+'-path.stderr')).write_bytes(result.stderr)
  report['tools_before']=tools
  assert os.environ.get('RUSTUP_TOOLCHAIN')=='1.95.0'
  for name in ('rustfmt','cargo','rustc'):
   row=run(name+'-version',[tools[name]['path'],'--version'],10)
   report['commands'][name+'-version']=row
   assert row['successful'],name+' version failed'
  assert b'1.95.0' in (OUT/'rustc-version/stdout').read_bytes()
  row=run('format',[tools['cargo']['path'],'fmt','--all'],60)
  report['commands']['format']=row
  after=capture('AFTER_FORMAT.json')
  report['changed_after_format']=changed(before,after)
  report['byte_changes_after_format']=sorted(name for name in before.keys()|after.keys()
    if name not in before or name not in after or
    any(before[name][key]!=after[name][key] for key in ('bytes','sha256','git_blob','mode')))
  report['formatted_files']=retain_files('outputs')
  assert row['successful'],'standard cargo fmt failed'
  assert set(before)==set(after),'formatter changed source inventory'
  assert set(report['changed_after_format'])<=set(FILES),'formatter changed another source member'
  assert all(after[name]['mode']==before[name]['mode'] for name in FILES)
  report['formatted_tree']=merkle(after)
  diff=git('diff','--no-ext-diff','--binary','--',*FILES)
  (OUT/'SOURCE.diff').write_bytes(diff);report['diff']=pin(diff)
  row=run('format-check',[tools['cargo']['path'],'fmt','--all','--','--check'],60)
  report['commands']['format-check']=row
  checked=capture('AFTER_CHECK.json')
  assert row['successful'] and checked==after,'format check failed or changed source'
  report['git_after']=git_identity()
  assert report['git_after']==identity,'formatting changed HEAD, tree or Git index'
  report['tools_after']={name:{'path':row['path'],'pin':pin(Path(row['path']).read_bytes())}
    for name,row in tools.items()}
  assert report['tools_before']==report['tools_after'],'toolchain changed during formatting'
  report['status']='PASS'
 except BaseException:
  report['status']='FAIL';report['exception']=traceback.format_exc()
  try:save(OUT/'AFTER_FAILURE.json',snapshot())
  except BaseException:report['failure_snapshot_exception']=traceback.format_exc()
  try:report['failure_source_files']=retain_files('failure-outputs')
  except BaseException:report['failure_output_exception']=traceback.format_exc()
 finally:
  report['wall_ns']=time.monotonic_ns()-started
  save(OUT/'RESULT.json',report)
  print(json.dumps(report,sort_keys=True))
 return 0 if report['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())

