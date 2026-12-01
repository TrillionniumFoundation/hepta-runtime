# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author for strict native ELF worker Header/Input admission."""
from pathlib import Path
import argparse,ast,hashlib,json,re,subprocess,sys
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
SHA=lambda data:hashlib.sha256(data).hexdigest()
GROUP = """
def parse_{name}(i:readbuf, w:mutbuf) -> u64:
    at = space(i, w)
    if at >= length(i):
        return bad(w)
    begin = byte(i, at)
    if begin != 123 and begin != 91:
        return bad(w)
    sequence = choose(begin == 91, 1, 0)
    close = choose(sequence != 0, 93, 125)
    put(w, 8, at + 1)
    index = 1
    seen = 0
    done = 0
    while done == 0:
        field = index
        if sequence == 0:
            amount = string(i, w, 4096, 65536)
            if get(w, 0) != 0:
                return 0
            field = key(w, amount, {nested})
            at = space(i, w)
            if at >= length(i) or byte(i, at) != 58:
                return bad(w)
            put(w, 8, at + 1)
        if field < 1 or field > 3 or (seen & (1 << field)) != 0:
            return bad(w)
        seen = seen | (1 << field)
        if field_{name}(i, w, field) == 0:
            return 0
        at = space(i, w)
        if at >= length(i):
            return bad(w)
        value = byte(i, at)
        if value == close:
            put(w, 8, at + 1)
            done = 1
        elif value == 44:
            put(w, 8, at + 1)
            index = index + 1
        else:
            return bad(w)
    if seen != 14:
        return bad(w)
    return 1
"""
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in("hepta","runtime","output"):ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args();root=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True);args.output.mkdir(mode=0o700,exist_ok=False)
    if subprocess.check_output(["git","rev-parse","HEAD"],cwd=hepta,text=True).strip()!=COMPILER:raise ValueError("original pinned compiler required")
    sys.dont_write_bytecode=True;sys.path.insert(0,str(hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    class Arithmetic(Builder):
        def expr(self,node):
            if isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id=="copy_range":
                values=[self.expr(arg)for arg in node.args];destination,source=values[:2]
                if destination==source:return self.op("buffer.move_within",[destination,*(self.cast(v,"usize")for v in values[2:])])
                borrowed=source[1]=="mutbuf"
                if borrowed:source=self.op("borrow.read",[source],"readbuf")
                result=self.op("buffer.copy_range",[destination,source,*(self.cast(v,"usize")for v in values[2:])])
                if borrowed:self.op("loan.end",[source])
                return result
            return super().expr(node)
    script=Path(__file__);body_path=script.with_name("rea_elf_header_source.py.txt");body=body_path.read_text()
    constants={k:int.from_bytes(v,"little")for k,v in {
        "KEY_INPUT":b"input","KEY_SHA":b"sha256","KEY_BYTES":b"bytes","KEY_PATH":b"path",
        "KEY_MAX_FILE_0":b"max_file","KEY_MAX_FILE_1":b"_bytes","KEY_MAX_ENTRIES_0":b"max_entr","KEY_MAX_ENTRIES_1":b"ies",
    }.items()}
    code=re.sub(r"\b("+"|".join(constants)+r")\b",lambda m:str(constants[m[0]]),body)
    code+=GROUP.format(name="header",nested=0)+GROUP.format(name="input",nested=1)
    # Pin the complete private framing tag instead of accepting a typographical
    # decimal literal in a development input.
    code=code.replace("3553152185812537928",str(int.from_bytes(b"HREELFO1","little")))
    for name,raw in[("author.py",script.read_bytes()),("source.py.txt",body_path.read_bytes()),("author-input.py.txt",code.encode())]:(args.output/name).write_bytes(raw)
    nodes=ast.parse(code).body
    if not all(isinstance(node,ast.FunctionDef)for node in nodes):raise ValueError("function-only input required")
    names={n.name:"f"+str(i)for i,n in enumerate(nodes)};signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
    total=total_scalar_functions(nodes);functions=[]
    for node in nodes:
        b=Arithmetic(node,names,signatures,total);b.statements(node.body)
        functions.append({"name":names[node.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
    doc=compact_authoring_cfg({"schema":"hepta.hia.program.v8","module":"hepta_runtime_rea_elf_header","functions":functions})
    raw=render_assembly(doc).encode();actual=assemble_program(raw).as_dict()
    if actual["functions"]!=doc["functions"]:raise ValueError("assembly inverse")
    ops=sum(len(b["ops"])for f in actual["functions"]for b in f["blocks"]);blocks=sum(len(f["blocks"])for f in actual["functions"])
    params=max(len(b["params"])for f in actual["functions"]for b in f["blocks"]);perfn=max(len(f["blocks"])for f in actual["functions"])
    if ops>8192 or blocks>1536 or len(raw)>1048576 or len(functions)>128 or params>16 or perfn>256:raise ValueError("unchanged compiler profile exceeded")
    meta={"schema":"hepta.runtime.rea-elf-header-composition.v1","compiler_commit":COMPILER,"source_bytes":len(raw),"source_sha256":SHA(raw),"author_input_sha256":SHA(body.encode()),"functions":names,"instructions":ops,"blocks":blocks,"max_block_params":params,"max_function_blocks":perfn,"workspace_bytes":135168,"max_header_bytes":65536,"max_snapshot_bytes":536870912,"scope":"Original Header/Input JSON struct and sequence forms, strict UTF-8 and integer/field admission; private prefix only","native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
    (args.output/"rea_elf_header.hepta").write_bytes(raw);(args.output/"composition.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:meta[k]for k in("source_bytes","source_sha256","instructions","blocks","max_block_params","max_function_blocks","native_hia_qualified")},sort_keys=True))
if __name__=="__main__":main()
