"""Rebuild the fixed HIA kernel with the unchanged pinned upstream direct emitter."""
import argparse,hashlib,json,sys
from pathlib import Path
COMMIT="321daf28ef230a532f0f382469a9f6fc4f4fa249"
IMPLEMENTATION="929d12c5e99c8df5cc8c138aad7e9d527560b31dd8953126beec0a2920f0febe"
SOURCE="1860185a0e5cfc01f7a4c06d9b2265d1688f222b2acc67a83d594b2ebca2c1f5"
NAME="wsp_f32_laya2379_transaction"
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler-root",required=True);ap.add_argument("--output-dir",required=True)
    ap.add_argument("--linker",default="ld");args=ap.parse_args()
    here=Path(__file__).resolve().parent;compiler=Path(args.compiler_root).resolve()
    pins=json.loads((here/"COMPILER_SOURCE_PINS.json").read_text())
    for name,pin in pins.items():
        raw=(compiler/"hepta"/name).read_bytes()
        if len(raw)!=pin["bytes"] or hashlib.sha256(raw).hexdigest()!=pin["sha256"]:raise ValueError("compiler source identity: "+name)
    if "hepta" in sys.modules:raise RuntimeError("fresh process without preloaded hepta required")
    sys.path.insert(0,str(compiler))
    from hepta.hia_program import verify_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine,_implementation_hash
    if _implementation_hash()!=IMPLEMENTATION:raise ValueError("backend implementation identity")
    source=(here/"PARAMETER_TRANSACTION.core.json").read_bytes()
    if hashlib.sha256(source).hexdigest()!=SOURCE:raise ValueError("fixed Core identity")
    out=Path(args.output_dir).resolve();out.mkdir(parents=True,exist_ok=False)
    checked=verify_program(source);image=emit_program_machine(checked,foreign_buffer_exports=((NAME,9988),))
    (out/"CANONICAL.core.json").write_bytes(checked.canonical_bytes)
    (out/"PARAMETER_TRANSACTION.o").write_bytes(image.object_bytes)
    (out/"PARAMETER_TRANSACTION.text.bin").write_bytes(image.text_bytes)
    commands=[]
    result=compile_program_machine(image,program=checked,output=out/"PARAMETER_TRANSACTION.so",
        kind="shared",linker=args.linker,command_log=commands,timeout_seconds=30)
    receipt={"schema":"hepta.wsp.hia-memory-patch-reproducible-build.v1","compiler_commit":COMMIT,
        "implementation_sha256":_implementation_hash(),"core_source_sha256":SOURCE,
        "canonical_core_sha256":checked.sha256,"object_sha256":image.sha256,"native_build":result,
        "commands":commands,"registered_mcp_tool":False,"production_service_modified":False}
    (out/"BUILD_RECEIPT.private.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    raw=(out/"PARAMETER_TRANSACTION.so").read_bytes()
    print(json.dumps({"native_sha256":hashlib.sha256(raw).hexdigest(),"native_bytes":len(raw),
        "object_sha256":image.sha256,"implementation_sha256":_implementation_hash()},sort_keys=True))
if __name__=="__main__":main()
