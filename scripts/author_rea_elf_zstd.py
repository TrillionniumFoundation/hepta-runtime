# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author for the native HIA ELF zstd child."""
from pathlib import Path
import argparse,ast,hashlib,json,re,subprocess,sys
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
SHA=lambda data:hashlib.sha256(data).hexdigest()
CONSTANTS={"REQUEST":int.from_bytes(b"HREDECO1","little"),"RESPONSE":int.from_bytes(b"HREDECR1","little"),
    "NONE":(1<<64)-1,"FSE_LL":4096,"FSE_OF":8192,"FSE_ML":12288,"FSE_HUF":16384,
    "PROBS":20480,"COUNTERS":22528,"WEIGHTS":24576,"HUF_BITS":24864,"HUF_RANKS":25152,"HUF_INDEXES":25280,
    "HUF_TABLE":28672,"SEQUENCES":32768,"LITERALS":1605632,"BLOCK":1736704,"HISTORY":1867776,
    "PRIME1":11400714785074694791,"PRIME2":14029467366897019727,"PRIME3":1609587929392839161,
    "PRIME4":9650029242287828579,"PRIME5":2870177450012600261}
DEFAULTS=[
    [4,3,2,2,2,2,2,2,2,2,2,2,2,1,1,1,2,2,2,2,2,2,2,2,2,3,2,1,1,1,1,1,-1,-1,-1,-1],
    [1,1,1,1,1,1,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1],
    [1,4,3,2,2,2,2,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,-1,-1,-1,-1,-1,-1,-1]
]
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in("hepta","runtime","output"):ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args();hepta=args.hepta.resolve(strict=True);root=args.runtime.resolve(strict=True);args.output.mkdir(mode=0o700,exist_ok=False)
    if subprocess.check_output(["git","rev-parse","HEAD"],cwd=hepta,text=True).strip()!=COMPILER:raise ValueError("fixed compiler differs")
    sys.dont_write_bytecode=True;sys.path.insert(0,str(hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    class Bytes(Builder):
        def expr(self,node):
            if isinstance(node,ast.BinOp)and isinstance(node.op,(ast.FloorDiv,ast.Mod)):
                left,right=self.expr(node.left),self.expr(node.right)
                return self.op("int.div.checked"if isinstance(node.op,ast.FloorDiv)else"int.rem.checked",[left,right],left[1])
            if isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id=="copy_range":
                values=[self.expr(arg)for arg in node.args];destination,source=values[:2]
                if destination==source:return self.op("buffer.move_within",[destination,*(self.cast(v,"usize")for v in values[2:])])
                borrowed=source[1]=="mutbuf"
                if borrowed:source=self.op("borrow.read",[source],"readbuf")
                result=self.op("buffer.copy_range",[destination,source,*(self.cast(v,"usize")for v in values[2:])])
                if borrowed:self.op("loan.end",[source])
                return result
            return super().expr(node)
    script=Path(__file__);body_path=script.with_name("rea_elf_zstd_source.py.txt");errors_path=script.with_name("rea_elf_zstd_errors.json")
    body=body_path.read_text();errors=json.loads(errors_path.read_text())
    code=re.sub(r"\b("+"|".join(CONSTANTS)+r")\b",lambda m:str(CONSTANTS[m[0]]),body)
    code+="\ndef default_probabilities(w:mutbuf, kind:u64) -> u64:\n"
    for kind,values in enumerate(DEFAULTS):
        code+=f"    if kind == {kind}:\n"
        for index,value in enumerate(values):
            code+=f"        put(w, {CONSTANTS['PROBS']+index*8}, {value&((1<<64)-1)})\n"
        code+=f"        return {len(values)}\n"
    code+="    return 0\n"
    code+="\ndef diagnostic(o:mutbuf, at:u64, code:u64) -> u64:\n"
    for key,value in errors.items():
        code+=f"    if code == {int(key)}:\n";raw=value.encode("ascii")
        for at in range(0,len(raw),8):
            part=raw[at:at+8];code+=f"        at = diagnostic_word(o, at, {int.from_bytes(part,'little')}, {len(part)})\n"
        code+="        return at\n"
    code+="    return at\n"
    for name,raw in[("author.py",script.read_bytes()),("source.py.txt",body_path.read_bytes()),("errors.json",errors_path.read_bytes()),("author-input.py.txt",code.encode())]:(args.output/name).write_bytes(raw)
    nodes=ast.parse(code).body;assert all(isinstance(node,ast.FunctionDef)for node in nodes)
    names={node.name:"f"+str(index)for index,node in enumerate(nodes)};signatures={node.name:([p.annotation.id for p in node.args.args],node.returns.id)for node in nodes};total=total_scalar_functions(nodes);functions=[]
    for node in nodes:
        builder=Bytes(node,names,signatures,total);builder.statements(node.body)
        functions.append({"name":names[node.name],"params":[builder.param(p)for p in builder.params],"returns":[builder.returns],"effects":["read","write","trap"],"entry":"b0","blocks":builder.blocks})
    document=compact_authoring_cfg({"schema":"hepta.hia.program.v8","module":"hepta_runtime_rea_elf_zstd","functions":functions})
    raw=render_assembly(document).encode();actual=assemble_program(raw).as_dict();assert actual["functions"]==document["functions"]
    ops=sum(len(b["ops"])for f in actual["functions"]for b in f["blocks"]);blocks=sum(len(f["blocks"])for f in actual["functions"]);maxparams=max(len(b["params"])for f in actual["functions"]for b in f["blocks"]);maxblocks=max(len(f["blocks"])for f in actual["functions"])
    assert ops<=8192 and blocks<=1536 and maxparams<=16 and maxblocks<=256 and len(functions)<=128 and len(raw)<=1048576,(ops,blocks,maxparams,maxblocks,len(raw))
    meta={"schema":"hepta.runtime.rea-elf-zstd-composition.v1","compiler_commit":COMPILER,"source_bytes":len(raw),"source_sha256":SHA(raw),"author_input_sha256":SHA(body.encode()),"errors_sha256":SHA(errors_path.read_bytes()),"functions":names,"instructions":ops,"blocks":blocks,"max_block_params":maxparams,"workspace_base_bytes":1867776,"maximum_history_bytes":134348800,"maximum_public_decoded_limit":536870912,"original_wrapper_sha256":SHA((root/"src/mcp/rea_elf_notes_compression.rs").read_bytes()),"native_hia_qualified":False,"public_worker_qualified":False,"scope":"Zstandard with the original 128 MiB window, 128 KiB blocks, 16 KiB delivery, FSE/Huffman sequences, destination error ordering and checksum; qualification pending"}
    (args.output/"rea_elf_zstd.hepta").write_bytes(raw);(args.output/"composition.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n");print(json.dumps({k:meta[k]for k in("source_bytes","source_sha256","instructions","blocks","max_block_params","native_hia_qualified")},sort_keys=True))
if __name__=="__main__":main()
