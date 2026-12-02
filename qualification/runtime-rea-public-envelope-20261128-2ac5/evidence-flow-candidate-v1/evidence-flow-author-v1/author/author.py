# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author for the private fresh ELF Evidence continuation controller."""
from pathlib import Path
import argparse,ast,hashlib,json,re,subprocess,sys
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
SHA=lambda data:hashlib.sha256(data).hexdigest()
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","runtime","output"):ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args(); root=args.runtime.resolve(strict=True); hepta=args.hepta.resolve(strict=True)
    args.output.mkdir(mode=0o700,exist_ok=False)
    if subprocess.check_output(["git","rev-parse","HEAD"],cwd=hepta,text=True).strip()!=COMPILER:raise ValueError("original pinned compiler required")
    sys.dont_write_bytecode=True;sys.path.insert(0,str(hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    script=Path(__file__);body_path=script.with_name("rea_elf_evidence_flow_source.py.txt");body=body_path.read_text()
    raw_constants={"REQUEST":b"HREFLQ01","RESPONSE":b"HREFLR01","STATE":b"HREFLW01","REPORT_RESPONSE":b"HREARVR1","BORROW":b"HREVBR01","APPEND_REQUEST":b"HREACQ01","APPEND_RESPONSE":b"HREACR01","FINAL_REQUEST":b"HREFNQ01","FINAL_RESPONSE":b"HREFNR01","SHA_REQUEST":b"HRSHAQ01","SHA_STATE":b"HSHA2561","CAN_REQUEST":b"HRCAVQ01","CAN_RESPONSE":b"HRCAVR01","JS_REQUEST":b"HRJSCQ01","JS_RESPONSE":b"HRJSCR01","NUMBER_REQUEST":b"HSJVAL01","FINISH_REQUEST":b"HRAVFQ01","FINISH_RESPONSE":b"HRAVFR01"}
    constants={k:int.from_bytes(v,"little")for k,v in raw_constants.items()}
    code=re.sub(r"\b("+"|".join(constants)+r")\b",lambda m:str(constants[m[0]]),body)
    for name,raw in [("author.py",script.read_bytes()),("source.py.txt",body_path.read_bytes()),("author-input.py.txt",code.encode())]:(args.output/name).write_bytes(raw)
    nodes=ast.parse(code).body
    if not all(isinstance(node,ast.FunctionDef)for node in nodes):raise ValueError("function-only input required")
    names={n.name:"f"+str(i)for i,n in enumerate(nodes)};signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
    total=total_scalar_functions(nodes);functions=[]
    for node in nodes:
        b=Builder(node,names,signatures,total);b.statements(node.body)
        functions.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
    doc=compact_authoring_cfg({"schema":"hepta.hia.program.v8","module":"hepta_runtime_rea_elf_evidence_flow","functions":functions})
    raw=render_assembly(doc).encode();actual=assemble_program(raw).as_dict()
    if actual["functions"]!=doc["functions"]:raise ValueError("assembly inverse")
    ops=sum(len(b["ops"])for f in actual["functions"]for b in f["blocks"]);blocks=sum(len(f["blocks"])for f in actual["functions"])
    params=max(len(b["params"])for f in actual["functions"]for b in f["blocks"]);perfn=max(len(f["blocks"])for f in actual["functions"])
    if ops>8192 or blocks>1536 or len(raw)>1048576 or len(functions)>128 or params>16 or perfn>256:raise ValueError("unchanged compiler profile exceeded")
    meta={"schema":"hepta.runtime.rea-elf-evidence-flow-composition.v1","compiler_commit":COMPILER,"source_bytes":len(raw),"source_sha256":SHA(raw),"author_input_sha256":SHA(body.encode()),"functions":names,"instructions":ops,"blocks":blocks,"max_block_params":params,"max_function_blocks":perfn,"scope":"Fresh ELF Evidence controller after actual report success: real edit lease, append/reserve, subject admission, two native canonical and SHA passes, actual numeric continuations, fresh verification and exact retained-finish reply commit; public/default integration remains unqualified","native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
    (args.output/"rea_elf_evidence_flow.hepta").write_bytes(raw);(args.output/"composition.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:meta[k]for k in ("source_bytes","source_sha256","instructions","blocks","max_block_params","max_function_blocks","native_hia_qualified")},sort_keys=True))
if __name__=="__main__":main()
