"""Recover the exact completed 0a7727 private release; never execute members."""
from pathlib import Path,PurePosixPath
from hashlib import sha256
import io,json,os,stat,sys,tarfile,time,traceback,urllib.request,zipfile
ROOT=Path('/home/qq/HeptaRuntimeTasks/hia-common-0a7727-c379-original-campaign-20261204-b1359-v1')
OUT=ROOT/'release-input'
WORK=ROOT/'release-readback-v1'
os.umask(0o077);WORK.mkdir(mode=0o700)
start=time.monotonic_ns()
expected={'hepta-runtime-release.tar.gz':{'bytes':11039262,'sha256':'3bc868433bed11ae9535edfe57064bcfebfb29c032a77a59bac8e1079f533cf1'},'manifest.json':{'bytes':21401,'sha256':'b262d1f080c93538d78eabed74d2a4453524ac227bbd53692393f07527102fff'}}
report={'schema':'hepta.runtime.0a7727.private-release-original-remote-readback.v1','passed':False,'artifact_id':15845056775,'run_id':47337595887,'build_job_id':145056840818,'source_commit':'0a7727ea05da105dc13269b87c437d8f38c682f3','source_tree':'73517c4b4313dad8d7eece4bd9d3463026717e01','executed_release_images':False,'whole_common_qualified':False}
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def read(p,limit):
 assert p.parent.resolve(strict=True)==p.parent
 f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  s=os.fstat(f);assert stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and s.st_size<=limit
  parts=[]
  while b:=os.read(f,1048576):parts.append(b)
  raw=b''.join(parts);assert len(raw)==s.st_size and stamp(s)==stamp(os.fstat(f))==stamp(p.lstat())
  return raw,stamp(s)
 finally:os.close(f)
def write(p,b):
 f=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
 try:
  done=0
  while done<len(b):done+=os.write(f,b[done:])
  os.fsync(f)
 finally:os.close(f)
 assert read(p,len(b))[0]==b
try:
 source,source_st=read(Path(__file__),65536);report['reader']={'path':str(Path(__file__)),**pin(source),'physical':source_st}
 request=json.loads(sys.stdin.buffer.read(16384))
 assert set(request)=={'artifact_id','download_url'} and request['artifact_id']==15845056775
 assert request['download_url'].startswith('https://sdmntprcentralus.oaiusercontent.com/')
 with urllib.request.urlopen(request['download_url'],timeout=120) as response:
  raw=response.read(11060952)
 assert pin(raw)=={'bytes':11060951,'sha256':'bd112f786f3aee33321d5be2a75fbf319d5cc00a49da535baa4b0de70846cc26'}
 write(WORK/'original-artifact.zip',raw)
 values={}
 with zipfile.ZipFile(io.BytesIO(raw)) as archive:
  infos=archive.infolist();assert len(infos)==2 and {i.filename for i in infos}==set(expected)
  for info in infos:
   assert not info.is_dir() and info.file_size==expected[info.filename]['bytes']
   data=archive.read(info)
   assert pin(data)==expected[info.filename]
   values[info.filename]=data
 manifest=json.loads(values['manifest.json'])
 assert manifest['source_commit']==report['source_commit'] and manifest['source_tree']==report['source_tree']
 members=[];seen=set();inside=None
 with tarfile.open(fileobj=io.BytesIO(values['hepta-runtime-release.tar.gz']),mode='r:gz') as archive:
  for member in archive:
   path=PurePosixPath(member.name)
   assert str(path)==member.name and not path.is_absolute() and path.parts[0]=='hepta-runtime' and all(x not in ('','..','.') for x in path.parts) and member.name not in seen
   seen.add(member.name)
   row={'name':member.name,'mode':member.mode,'uid':member.uid,'gid':member.gid,'bytes':member.size,'type':'directory' if member.isdir() else 'file'}
   if member.isdir():assert member.size==0 and member.mode==0o755
   else:
    assert member.isfile() and member.mode in (0o644,0o755) and member.size<=64<<20
    stream=archive.extractfile(member);data=stream.read(member.size+1)
    assert len(data)==member.size
    row.update(pin(data))
    if member.name=='hepta-runtime/manifest.json':inside=data
   members.append(row)
 assert sum(x['type']=='file' for x in members)==117 and sum(x['type']=='directory' for x in members)==10
 assert inside==values['manifest.json']
 for name,data in values.items():write(OUT/name,data)
 assert read(WORK/'original-artifact.zip',11060951)[0]==raw
 for name,data in values.items():assert read(OUT/name,len(data))[0]==data
 assert read(Path(__file__),65536)==(source,source_st)
 report.update(passed=True,zip=pin(raw),files=expected,tar_members=members,all_original_zip_crc_and_tar_regular_bytes_read=True,inside_outside_manifest_equal=True,physical_inputs={name:{'path':str(OUT/name),**pin(data),'physical':read(OUT/name,len(data))[1]} for name,data in values.items()})
except BaseException:report['error']=traceback.format_exc()
report['elapsed_ns']=time.monotonic_ns()-start
raw=json.dumps(report,indent=2,sort_keys=True).encode()+b'\n'
write(WORK/'REPORT.json',raw)
print(json.dumps({'passed':report['passed'],'report':pin(raw),'output':str(WORK)},sort_keys=True),flush=True)
raise SystemExit(0 if report['passed'] else 1)
