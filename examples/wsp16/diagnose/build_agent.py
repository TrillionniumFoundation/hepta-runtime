"""Compile the HIA diagnostics in a new target directory with the adjacent WSP15 toolchain."""
from pathlib import Path
import sys,json
D=Path(__file__).resolve().parent
v15=Path(sys.argv[3]).resolve()if len(sys.argv)>3 else D.parents[1]/"wsp15"
sys.path.insert(0,str(v15))
from build import compiler,require,sha
target=Path(sys.argv[2]).resolve()
target.mkdir(parents=True,exist_ok=True)
record={}
with compiler(Path(sys.argv[1]).resolve())as (assemble,machine):
    for name in ("route16","gap16","path16"):
        src=(D/"code"/(name+".hepta")).read_bytes()
        path=target/f"lib{name}.so"
        result=machine(assemble(src),path,linker="ld",foreign_buffer_exports=((name,1<<20),))
        require(name in result["exports"] and result["claims"]["direct_machine_code"] and
                not result["claims"]["fallback_used"] and sha(path.read_bytes())==result["artifact_sha256"],name)
        record[name]={k:result[k]for k in ("artifact_sha256","core_sha256","machine_text_sha256",
                                         "machine_text_bytes","claims","target")}
        record[name]["source_sha256"]=sha(src)
(target/"build.json").write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
print({k:v["machine_text_bytes"]for k,v in record.items()})
