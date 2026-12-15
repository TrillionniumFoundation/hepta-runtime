"""Existing NumPy deps path; run the unchanged sealed BANK7 program once."""
from pathlib import Path
import hashlib,json,os,runpy,stat,sys
HERE=Path(__file__).resolve().parent
ROOT=Path("/home/qian-qi/wsp_bank7_two_arm_20261215_5177_v1")
ENV_SHA="b0f6406113fb69cd937d695a7788982af46025ff19cc1981c1bb0759bb078153"
PROGRAM_SHA="4fbb34fd8ad11f2301d359e740dd8fe03fd2c421a620e0cc91cc07e5ff69415d"
SEAL_SHA="1e8e8d8129e622c0f8915f04393292fc78896bcf87f2ad8919d56e08e182bac3"
def checked(path,pin,cap=134217728):
    p=Path(path)
    if not p.is_absolute() or p.resolve()!=p:raise ValueError("bootstrap absolute regular path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_size!=pin["bytes"] or a.st_size>cap:
            raise ValueError("bootstrap bounded identity")
        hh=hashlib.sha256()
        with os.fdopen(os.dup(fd),"rb") as f:
            while True:
                b=f.read(1048576)
                if not b:break
                hh.update(b)
        z=os.fstat(fd)
        sid=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        if sid(a)!=sid(z) or hh.hexdigest()!=pin["sha256"]:
            raise ValueError("bootstrap dependency changed")
    finally:os.close(fd)
raw=(HERE/"NUMERIC_BINDING.json").read_bytes()
if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=ENV_SHA:
    raise ValueError("bootstrap numeric binding")
env=json.loads(raw)
checked(sys.executable,env["python"])
for pin in [env["numpy_module"],env["numpy_extension"],*env["selected_loaded_libraries"]]:
    checked(pin["path"],pin)
source=ROOT/"source_v1"
for name,pin in [
    ("run_bank.py",{"bytes":13085,"sha256":PROGRAM_SHA}),
    ("SOURCE_SEAL.json",{"bytes":1884,"sha256":SEAL_SHA})]:
    checked(source/name,pin,1048576)
deps=Path(env["known_deps_path"])
if not deps.is_dir() or deps.resolve()!=deps:raise ValueError("fixed existing deps path")
sys.path.insert(0,str(deps))
# runpy uses its documented temporary argv[0]; real sys.orig_argv is untouched.
runpy.run_path(str(source/"run_bank.py"),run_name="__main__")
