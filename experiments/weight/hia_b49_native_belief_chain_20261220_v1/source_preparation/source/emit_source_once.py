"""Emit one HIA source file only; this module never assembles, links or executes it."""
from pathlib import Path
import ast, hashlib, json, os, sys, time
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
BUILDER_SHA="c4a7ec2a16a858e1a56c6b7bb9508a71f5f7ffe54d08871a8755a46007a9ac53"

def write_new(path, raw):
    with path.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    return {"path":path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def main():
    started=time.monotonic();cpu=time.process_time()
    if hashlib.sha256((ROOT/"hia_builder.py").read_bytes()).hexdigest()!=BUILDER_SHA:
        raise ValueError("retained assembly text builder changed")
    raw=(ROOT/"CONSTANTS_FROZEN.json").read_bytes()
    proof=json.loads((ROOT/"CONSTANT_EXACT_BOUND_RESULT.json").read_bytes())
    if not proof["passed"] or proof["constants"]["sha256"]!=hashlib.sha256(raw).hexdigest():
        raise ValueError("original exact constant preparation identity")
    constants=json.loads(raw)
    before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob("*.py"))}
    for p in sorted(ROOT.glob("*.py")):
        ast.parse(p.read_bytes(),filename=str(p))
    write_new(ROOT/"SOURCE_EMISSION_CLAIM.json",
              (json.dumps({"key":"wsp601614-b49-chain-source-emission-20261220-v1",
                           "automatic_retry":False,"compiler_or_native_calls":0},sort_keys=True)+"\n").encode())
    sys.path.insert(0,str(ROOT))
    from hia_builder import Builder
    from generate_reciprocal import append_reciprocal
    from generate_sigmoid import append_sigmoid
    from generate_b49_dot import append_dot_and_hidden_check
    from generate_entries import append_entry
    b=Builder()
    b.lines[0]="hia-asm.v1 hepta.hia.program.fp64_words_research.v1 b49_sigmoid_chain_v1"
    append_reciprocal(b);append_sigmoid(b,constants);append_dot_and_hidden_check(b)
    append_entry(b,True);append_entry(b,False)
    output=("\n".join(b.lines)+"\n").encode()
    artifact=write_new(ROOT/"b49_sigmoid_chain.hepta",output)
    after={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(ROOT.glob("*.py"))}
    if before!=after:
        raise ValueError("source bytes changed during emission")
    receipt={"schema":"hepta.b49-chain.source-emission.v1","passed":True,"source_only":True,
             "artifact":artifact,"constants_sha256":hashlib.sha256(raw).hexdigest(),
             "input_python_sources":before,"source_lines":len(b.lines),"SSA_values":b.serial,
             "assembly_emissions":0,"compiler_calls":0,"native_calls":0,"model_or_solver_calls":0,
             "source_text_generations":1,"CPU_seconds":time.process_time()-cpu,
             "wall_seconds":time.monotonic()-started}
    write_new(ROOT/"SOURCE_EMISSION_RECEIPT.json",
              (json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode())
    print(json.dumps(receipt,sort_keys=True))

if __name__=="__main__":
    main()

