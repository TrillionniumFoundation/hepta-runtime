"""Read one fixed data-only inventory artifact completely; execute no member."""
from pathlib import Path,PurePosixPath
import hashlib,io,json,os,signal,stat,time,urllib.request,zipfile

START=time.monotonic_ns()
def expire(*_):raise TimeoutError('complete inventory artifact read exceeded 60 seconds')
signal.signal(signal.SIGALRM,expire);signal.setitimer(signal.ITIMER_REAL,60)
ROOT=Path(__file__).absolute().parent/'actual-run47376305047'
ROOT.mkdir(mode=0o700,exist_ok=False)
request=json.loads(Path('/tmp/bytes-inventory-artifact-download.json').read_bytes())
with urllib.request.urlopen(request['url'],timeout=15) as response:
 raw=response.read(request['bytes']+1)
assert len(raw)==request['bytes'] and hashlib.sha256(raw).hexdigest()==request['sha256']
(ROOT/'original.zip').write_bytes(raw)
rows=[];names=set();total=0
with zipfile.ZipFile(io.BytesIO(raw)) as archive:
 for info in archive.infolist():
  name=info.filename;p=PurePosixPath(name)
  assert not info.is_dir() and name==p.as_posix() and not p.is_absolute() and '..' not in p.parts and name not in names
  mode=info.external_attr>>16
  assert stat.S_IFMT(mode) in (0,stat.S_IFREG) and not info.flag_bits&1
  names.add(name);total+=info.file_size;assert total<=128<<20
  data=archive.read(info);assert len(data)==info.file_size
  target=ROOT/'members'/name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  with target.open('xb') as stream:stream.write(data)
  assert target.read_bytes()==data
  rows.append(dict(path=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
   git_blob=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest(),crc32=info.CRC))
report=dict(schema='hepta.runtime.complete-inventory-artifact-readback.v1',status='PASS',
 artifact_id=15862878271,run=47376305047,job=145192196384,head='8b1833b94983c444ff26ffaba4c8dc05792ad3aa',
 zip_bytes=len(raw),zip_sha256=hashlib.sha256(raw).hexdigest(),member_count=len(rows),logical_bytes=total,
 members=rows,elapsed_ns=time.monotonic_ns()-START,budget_seconds=60,executed_artifact_members=0)
encoded=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode()
with (ROOT/'complete-readback.json').open('xb') as stream:stream.write(encoded);stream.flush();os.fsync(stream.fileno())
assert (ROOT/'complete-readback.json').read_bytes()==encoded
print(json.dumps({k:report[k] for k in ('status','member_count','logical_bytes','elapsed_ns')},sort_keys=True),flush=True)
assert time.monotonic_ns()-START<60_000_000_000
signal.setitimer(signal.ITIMER_REAL,0)
