from __future__ import annotations
import hashlib,json,os,stat,sys
from pathlib import Path
BASE=Path('/home/qq/hia-current-service-a205-v2')
SOURCE=Path('/home/qq/hia-current-service-a205-v2/readonly-source-controls-9cab71c9-r1/successor/hia/authoring/current_authority_g3')
SETUP=BASE/'readonly-four-gates-fe512d82-9cab71c9-r2-driver'
OUT=BASE/'readonly-four-gates-fe512d82-9cab71c9-r2'
PINS={'run_readonly.py':{'bytes':10979,'sha256':'e4a1e7d9edbe28a9329e2b423f76a9c5518053b8e51639e2303770333affcecc'},'readonly_semantics.py':{'bytes':64123,'sha256':'28dc8f93fe5e4311bba6a055329435b8a46e83f2c924d990b9a076d734285061'}}
def regular(path):
 assert path.resolve(strict=True)==path
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
 def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
 try:
  first=os.fstat(fd);assert stat.S_ISREG(first.st_mode) and first.st_nlink==1 and stat.S_IMODE(first.st_mode)==0o644
  parts=[]
  while b:=os.read(fd,1<<20):parts.append(b)
  raw=b''.join(parts)
  assert len(raw)==first.st_size and stamp(first)==stamp(os.fstat(fd))==stamp(path.lstat())
  return raw,stamp(first)
 finally:os.close(fd)
assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
os.umask(0o022)
SETUP.mkdir(mode=0o700,exist_ok=False)
assert not OUT.exists(),'exclusive original-gate output already exists'
captured={}
for name,wanted in PINS.items():
 raw,identity=regular(SOURCE/name)
 assert {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}==wanted
 captured[name]=(raw,identity)
line=b'import traceback  # Complete captured qualifier imports must precede the guard.\n'
assert captured['readonly_semantics.py'][0].count(line)==1
assert hashlib.sha256(captured['readonly_semantics.py'][0].replace(line,b'',1)).hexdigest()=='0d4ecc9cd275075c338851e87d1538ba19840e5cafb6b3151aadd7faa3658a09'
(SETUP/'SOURCE.json').write_text(json.dumps({'author_commit':'9cab71c990ce22f2f408131a9ffaf962d18b2a33','source_root':str(SOURCE),'files':PINS,'complete_predecessor_source_inverse_exact':True,'original_gate_limits':[180,60,60,180]},sort_keys=True,indent=2)+'\n')
program=SOURCE/'run_readonly.py'
sys.argv=[str(program),'--capture',str(BASE/'readonly-capture-fe512d82-new-origin-r3/capture'),'--source-sha256','389e7c54f685cff1f745a965a1e6ab8fc6bdc8743f3e94def3ecf6f1e6769a22','--semantic-reader',str(SOURCE/'readonly_semantics.py'),'--semantic-reader-sha256',PINS['readonly_semantics.py']['sha256'],'--output',str(OUT)]
try:
 exec(compile(captured['run_readonly.py'][0],str(program),'exec',dont_inherit=True),{'__name__':'__main__','__file__':str(program)})
finally:
 for name,wanted in captured.items():assert regular(SOURCE/name)==wanted,'actual executed source changed'
