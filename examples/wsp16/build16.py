"""Build the emitted HIA programs with the pinned WSP15 toolchain."""
import sys,json,argparse
from pathlib import Path
D=Path(__file__).resolve().parent
sys.path.insert(0,str(D.parent/"wsp15"))
from build import compiler,require,sha

def build16(source,target):
    target.mkdir(parents=True,exist_ok=True)
    receipt={}
    with compiler(source)as (assemble,machine):
        for path in sorted((D/"code").glob("*.hepta")):
            name=path.stem
            src=path.read_bytes()
            lib=target/f"libwsp16_{name}.so"
            result=machine(assemble(src),lib,linker="ld",foreign_buffer_exports=((name,1<<20),))
            require(result["claims"]["direct_machine_code"] and not result["claims"]["fallback_used"]
                    and name in result["exports"],"native export failed")
            require(sha(lib.read_bytes())==result["artifact_sha256"],"artifact")
            receipt[name]={k:result[k]for k in ("core_sha256","machine_text_sha256",
                "machine_text_bytes","artifact_sha256","claims","target")}
            receipt[name]["source_sha256"]=sha(src)
    (target/"build.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print({k:v["machine_text_bytes"] for k,v in receipt.items()})

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("compiler",type=Path);p.add_argument("target",type=Path)
    args=p.parse_args()
    build16(args.compiler,args.target.resolve())
