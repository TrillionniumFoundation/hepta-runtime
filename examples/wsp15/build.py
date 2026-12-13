"""Build portable .hepta programs using the HIA Core compiler and GNU ld."""
import argparse, hashlib, json, tempfile, zipfile, sys
from pathlib import Path
from contextlib import contextmanager

D = Path(__file__).resolve().parent
def require(ok, msg):
    if not ok: raise ValueError(msg)

def sha(data): return hashlib.sha256(data).hexdigest()

@contextmanager
def compiler(source):
    with tempfile.TemporaryDirectory() as temp:
        if source.is_dir():
            root = source
        else:
            root = Path(temp)
            data = source.read_bytes()
            require(sha(data) == "3f5d78a3210af662ee8bb63bea6c6305aab8f6fd5e7831deee024f126ab017cb",
                    "expected the frozen R14 agent/input/hia_sources.zip")
            with zipfile.ZipFile(source) as z: z.extractall(root)
        require("hepta" not in sys.modules, "clean process")
        sys.path.insert(0,str(root.resolve()))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import build_program_machine
        sys.path.pop(0)
        yield assemble_program, build_program_machine

def build(source, target):
    target.mkdir(parents=True, exist_ok=True)
    receipt = {}
    with compiler(source) as (assemble, machine):
        for name in ("accum","project","locate","swap","envelope","selector","swap_price","dominance"):
            src = (D / "code" / (name+".hepta")).read_bytes()
            lib = target/("libwsp15_"+name+".so")
            result = machine(assemble(src),lib,linker="ld",foreign_buffer_exports=((name,1<<20),))
            require(result['claims']['direct_machine_code'] and not result['claims']['fallback_used']
                    and name in result['exports'], "native export failed")
            require(sha(lib.read_bytes())==result['artifact_sha256'],"artifact")
            receipt[name]={k:result[k]for k in ("core_sha256","machine_text_sha256","machine_text_bytes","artifact_sha256","claims","target")}
            receipt[name]['source_sha256']=sha(src)
    (target/"build.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("compiler",type=Path)
    p.add_argument("target",type=Path)
    args=p.parse_args()
    build(args.compiler,args.target.resolve())
