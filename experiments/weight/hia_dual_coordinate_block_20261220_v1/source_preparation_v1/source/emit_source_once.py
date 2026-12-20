"""Generate one new HIA text file only. No compiler, oracle or target execution."""
from pathlib import Path
import ast, hashlib, json, os, sys, time
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
RETAINED={
    "hia_builder.py":"c4a7ec2a16a858e1a56c6b7bb9508a71f5f7ffe54d08871a8755a46007a9ac53",
    "generate_reciprocal.py":"a4759dee0a2daf466cc5e9411ebdbfd0ebbd96595ecf3c03dd91d6bbbbd71f81",
    "fp_word_oracle.py":"d55ae9cac111e30e5a02a126bf9984fb9a1b0351ee2df381e7936a712f6aefb3",
    "belief_layout.py":"c54361b1d61e57edd72fe81326bde38e072b27f8a0dcc51c3e1b924fffb94d8c",
}
def write_new(path,value):
    raw=value if type(value) is bytes else (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {"path":path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
    cpu=time.process_time();wall=time.monotonic()
    for name,digest in RETAINED.items():
        if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=digest:
            raise ValueError("retained source identity: "+name)
    before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob("*.py"))}
    for p in sorted(ROOT.glob("*.py")):
        ast.parse(p.read_bytes(),filename=str(p))
    write_new(ROOT/"SOURCE_EMISSION_CLAIM.json",{
        "key":"wsp601614-dual-coordinate-block-source-emission-20261220-v1",
        "automatic_retry":False,"compiler_native_or_reference_calls":0})
    sys.path.insert(0,str(ROOT))
    from hia_builder import Builder
    from generate_reciprocal import append_reciprocal
    from generate_dual_validation import append_validation
    from generate_dual_row import append_row
    from generate_dual_entry import append_entry
    b=Builder()
    b.lines[0]="hia-asm.v1 hepta.hia.program.fp64_words_research.v1 dual_coordinate_block_v1"
    append_reciprocal(b);append_validation(b);append_row(b);append_entry(b)
    raw=("\n".join(b.lines)+"\n").encode()
    artifact=write_new(ROOT/"dual_coordinate_block.hepta",raw)
    after={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob("*.py"))}
    if after!=before:
        raise ValueError("source changed during text generation")
    receipt={"schema":"hepta.dual-coordinate-block.source-emission.v1","source_only":True,
             "source_text_generations":1,"assembly_emissions":0,"compiler_calls":0,
             "native_calls":0,"oracle_calls":0,"matrix_solver_model_or_DP_calls":0,
             "artifact":artifact,"source_lines":len(b.lines),"SSA_values":b.serial,
             "input_python_sources":before,"CPU_seconds":time.process_time()-cpu,
             "wall_seconds":time.monotonic()-wall}
    write_new(ROOT/"SOURCE_EMISSION_RECEIPT.json",receipt)
    print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":
    main()

