"""Bounded full-CLI registered Reset roundtrip qualification."""
from pathlib import Path
import gzip,hashlib,json,os,platform,shutil,subprocess,tarfile,time
ROOT=Path('/home/qian-qi/work/wsp-reset-roundtrip-20261204-v1')
SOURCE=ROOT/'source'
BUILD_SHA='13f6503d5fe080bb13ac7b1a1f5f6742bf04a3d5511918ce26f1b6e35031ee0b'
BINARY_SHA='c13c065e7bf41976f2f9c7efbdfa126162d016dac8dc727435abb652dea7df4a'
MANIFEST_SHA='9cd88365dd06930933a853e77ffb72e228de7719720897332a057934cfdd927a'
ARCHIVE=Path('/home/qian-qi/work/wsp-reset-roundtrip-stdio-harness-20261204-v1.tar.gz')
ARCHIVE_SHA='adf6c7f51a93222b1cae7325dc753c8c56d51dbe8e007d1a2479235cb2505182'
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def manifest():return {str(p.relative_to(SOURCE)):{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(SOURCE.rglob('*')) if p.is_file()}
started=time.perf_counter()
assert digest(ROOT/'BUILD_V3.json')==BUILD_SHA
build=json.loads((ROOT/'BUILD_V3.json').read_text())
assert build['status']=='PASS' and build['binary_sha256']==BINARY_SHA
assert digest(ROOT/'SOURCE_MANIFEST_V2.json')==MANIFEST_SHA
before=json.loads((ROOT/'SOURCE_MANIFEST_V2.json').read_text());assert manifest()==before
assert digest(ARCHIVE)==ARCHIVE_SHA
harness=ROOT/'stdio-harness-v1';harness.mkdir(mode=0o700,exist_ok=False)
with tarfile.open(ARCHIVE,'r:gz') as t:
 assert set(t.getnames())=={'stdio_roundtrip.py','mcp_transport.py','owned_cleanup.py'} and all(m.isfile() for m in t.getmembers())
 t.extractall(harness,filter='data')
inputs={p.name:{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(harness.iterdir())}
qualified=ROOT/'qualified-cli-v1';qualified.mkdir(mode=0o700,exist_ok=False)
binary=qualified/'hepta-runtime';original=Path(build['binary_path'])
assert digest(original)==BINARY_SHA
shutil.copyfile(original,binary);binary.chmod(0o700)
assert binary.stat().st_nlink==1 and digest(binary)==BINARY_SHA
output=ROOT/'stdio-v1'
argv=['/usr/bin/python3',str(harness/'stdio_roundtrip.py'),'--source',str(SOURCE),'--binary',str(binary),'--expected-binary-sha256',BINARY_SHA,'--output',str(output)]
env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',TMPDIR=str(ROOT/'tmp'));os.umask(0o077)
receipt={'schema':'hepta.reset-roundtrip.registered-mcp-execution.v1','status':'running','argv':argv,
 'binary_sha256':BINARY_SHA,'build_receipt_sha256':BUILD_SHA,'source_manifest_sha256':MANIFEST_SHA,
 'harness_archive_sha256':ARCHIVE_SHA,'harness_files':inputs,'hostname':platform.node(),'platform':platform.platform(),
 'memory_cap_bytes':2147483648,'cpu_quota_percent':100,'nice':19,'live_services_modified':False,'separate_client_restore_rpc':False}
try:
 with (ROOT/'stdio-v1.stdout').open('wb') as out,(ROOT/'stdio-v1.stderr').open('wb') as err:
  p=subprocess.run(argv,cwd=harness,env=env,stdout=out,stderr=err,timeout=210)
 receipt['exit_code']=p.returncode;receipt['source_unchanged']=manifest()==before
 receipt['binary_copies_unchanged']=digest(binary)==digest(original)==BINARY_SHA
 result=json.loads((output/'RESULT.json').read_text());receipt['result_sha256']=digest(output/'RESULT.json');receipt['result_status']=result['status']
 transcript=output/'rpc-transcript.json';packed=output/'rpc-transcript.json.gz';packed.write_bytes(gzip.compress(transcript.read_bytes(),mtime=0))
 receipt['transcript_sha256']=digest(transcript);receipt['transcript_gzip_sha256']=digest(packed)
 assert p.returncode==0 and result['status']=='PASS'
 assert receipt['source_unchanged'] and receipt['binary_copies_unchanged']
 receipt['status']='PASS'
except BaseException as error:
 receipt.update(status='FAIL',error=f'{type(error).__name__}: {error}')
 raise
finally:
 receipt['elapsed_seconds']=time.perf_counter()-started
 receipt['streams']={n:{'bytes':(ROOT/n).stat().st_size,'sha256':digest(ROOT/n)} for n in ['stdio-v1.stdout','stdio-v1.stderr'] if (ROOT/n).is_file()}
 (ROOT/'STDIO_EXECUTION_V1.json').write_text(json.dumps(receipt,indent=2)+'\n')
 print(json.dumps(receipt))
