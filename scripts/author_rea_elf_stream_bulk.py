# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author of the HIA ELF typed-IR streaming JSON renderer."""
from pathlib import Path
import argparse,ast,hashlib,json,re,subprocess,sys
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
SHA=lambda data:hashlib.sha256(data).hexdigest()

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","runtime","output"):
        ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args();root=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True)
    args.output.mkdir(mode=0o700,exist_ok=False)
    if subprocess.check_output(["git","rev-parse","HEAD"],cwd=hepta,text=True).strip()!=COMPILER:
        raise ValueError("ELF renderer requires the original pinned compiler")
    sys.dont_write_bytecode=True;sys.path.insert(0,str(hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    class Arithmetic(Builder):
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
    script=Path(__file__);body_path=script.with_name("rea_elf_stream_bulk_source.py.txt");tables_path=script.with_name("rea_elf_stream_tables.json")
    body=body_path.read_text();tables=json.loads(tables_path.read_text())
    constants={"MAGIC_STATE":int.from_bytes(b"HREELFS1","little"),"MAGIC_STREAM":int.from_bytes(b"HRESTRS1","little"),"MAGIC_RESPONSE":int.from_bytes(b"HRESTRR1","little")}
    constants.update({name:index for index,name in enumerate(tables,1)})
    code=re.sub(r"\b("+"|".join(constants)+r")\b",lambda m:str(constants[m[0]]),body)
    banks=(len(tables)+39)//40
    code+="\ndef literal(o:mutbuf, w:mutbuf, code:u64) -> u64:\n"
    for bank in range(banks-1):
        code+=f"    if code <= {(bank+1)*40}:\n        return literal_{bank}(o, w, code)\n"
    code+=f"    return literal_{banks-1}(o, w, code)\n"
    values=list(tables.items())
    for bank in range(banks):
        code+=f"\ndef literal_{bank}(o:mutbuf, w:mutbuf, code:u64) -> u64:\n"
        for index,(name,text) in enumerate(values[bank*40:(bank+1)*40],bank*40+1):
            raw=text.encode("ascii");code+=f"    if code == {index}:\n"
            for at in range(0,len(raw),8):
                part=raw[at:at+8];code+=f"        word(o, w, {int.from_bytes(part,'little')}, {len(part)})\n"
            code+="        return 0\n"
        code+="    put(w, 616, 1)\n    return 0\n"
    for name,raw in [("author.py",script.read_bytes()),("source.py.txt",body_path.read_bytes()),("tables.json",tables_path.read_bytes()),("author-input.py.txt",code.encode())]:
        (args.output/name).write_bytes(raw)
    nodes=ast.parse(code).body
    if not all(isinstance(node,ast.FunctionDef)for node in nodes):
        raise ValueError("ELF renderer author input is not function-only")
    names={node.name:"f"+str(index)for index,node in enumerate(nodes)}
    signatures={node.name:([p.annotation.id for p in node.args.args],node.returns.id)for node in nodes}
    total=total_scalar_functions(nodes);functions=[]
    for node in nodes:
        builder=Arithmetic(node,names,signatures,total);builder.statements(node.body)
        functions.append({"name":names[node.name],"params":[builder.param(p)for p in builder.params],
                          "returns":[builder.returns],"effects":["read","write","trap"],"entry":"b0","blocks":builder.blocks})
    document=compact_authoring_cfg({"schema":"hepta.hia.program.v8","module":"hepta_runtime_rea_elf_stream_bulk","functions":functions})
    raw=render_assembly(document).encode();actual=assemble_program(raw).as_dict()
    if actual["functions"]!=document["functions"]:raise ValueError("ELF renderer HIA roundtrip differs")
    operations=sum(len(b["ops"])for f in actual["functions"]for b in f["blocks"])
    blocks=sum(len(f["blocks"])for f in actual["functions"])
    maxparams=max(len(b["params"])for f in actual["functions"]for b in f["blocks"])
    maxblocks=max(len(f["blocks"])for f in actual["functions"])
    if operations>8192 or blocks>1536 or len(functions)>128 or len(raw)>1048576 or maxparams>16 or maxblocks>256:
        raise ValueError("ELF renderer exceeds the unchanged native compiler profile")
    metadata={"schema":"hepta.runtime.rea-elf-stream-composition.v1","compiler_commit":COMPILER,
              "source_bytes":len(raw),"source_sha256":SHA(raw),"author_input_sha256":SHA(body.encode()),
              "literal_table_sha256":SHA(tables_path.read_bytes()),"functions":names,"instructions":operations,
              "blocks":blocks,"max_block_params":maxparams,"max_function_blocks":maxblocks,
              "scope":"Native bulk-copy streaming JSON span plan over the original typed parser IR; private and public envelopes; bounded output chunks and original 3,288,334,336-byte reply ceiling",
              "native_hia_qualified":False,"public_route_qualified":False,"whole_runtime_qualified":False}
    (args.output/"rea_elf_stream_bulk.hepta").write_bytes(raw)
    (args.output/"composition.json").write_text(json.dumps(metadata,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:metadata[k]for k in("source_bytes","source_sha256","instructions","blocks","max_block_params","max_function_blocks","native_hia_qualified")},sort_keys=True))

if __name__=="__main__":
    main()
