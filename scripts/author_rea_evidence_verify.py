# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author original general verify_record semantics and bounded native text output."""
from pathlib import Path
import argparse,ast,hashlib,json,re,subprocess,sys
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
SHA=lambda b:hashlib.sha256(b).hexdigest()
def append_tables(spec):
    lines=[]
    keys=spec["keys"];lits={int(k):v.encode() for k,v in spec["literals"].items()}
    def header(name,args):lines.extend(["",f"def {name}({args}) -> u64:"])
    def retcases(cases,default="0"):
        for test,value in cases:lines.extend([f"    if {test}:",f"        return {value}"])
        lines.append(f"    return {default}")
    header("literal_length","literal:u64")
    batches=[list(lits)[i:i+24]for i in range(0,len(lits),24)]
    retcases([(f"literal <= {b[-1]}",f"literal_length_{n}(literal)")for n,b in enumerate(batches)])
    for n,b in enumerate(batches):
        header(f"literal_length_{n}","literal:u64")
        retcases([(f"literal == {k}",str(len(lits[k])))for k in b])
    header("literal_word","literal:u64, index:u64")
    retcases([(f"literal <= {b[-1]}",f"literal_word_{n}(literal, index)")for n,b in enumerate(batches)])
    for n,b in enumerate(batches):
        header(f"literal_word_{n}","literal:u64, index:u64")
        lines.extend(["    key = (literal << 16) | index","    value = 0"])
        for k in b:
            data=lits[k]
            for p in range(0,len(data),8):
                lines.append(f"    value = choose(key == {(k<<16)|(p//8)}, {int.from_bytes(data[p:p+8],'little')}, value)")
        lines.append("    return value")
    header("literal_byte","literal:u64, position:u64")
    lines.append("    return (literal_word(literal, position >> 3) >> ((position & 7) << 3)) & 255")
    header("key_name","i:readbuf, w:mutbuf, node:u64")
    lines.extend(["    at = load(i, node + 40)","    size = load(i, node + 48)"])
    # Separate groups retain the compiler's unchanged per-function block cap.
    lines.extend(["    first = key_name_a(i, w, at, size)","    if first != 0:","        return first","    return key_name_b(i, w, at, size)"])
    for name,ids in [("a",range(1,20)),("b",range(20,len(keys)+1))]:
        header("key_name_"+name,"i:readbuf, w:mutbuf, at:u64, size:u64")
        retcases([(f"literal_match(i, w, at, size, {k}) != 0",str(k))for k in ids])
    header("required_key","schema:u64, index:u64")
    for sk,(required,optional)in spec["schemas"].items():
        ids=[keys.index(k)+1 for k in required]
        lines.append(f"    if schema == {sk}:")
        for p in range(0,len(ids),8):
            value=int.from_bytes(bytes(ids[p:p+8]),'little')
            lines.extend([f"        if index >= {p} and index < {min(p+8,len(ids))}:",f"            return ({value} >> ((index - {p}) << 3)) & 255"])
        lines.append("        return 0")
    lines.append("    return 0")
    header("allowed_keys","schema:u64")
    retcases([(f"schema == {sk}",str(sum(1<<keys.index(k)for k in required+optional)))for sk,(required,optional)in spec["schemas"].items()])
    header("enum_value","i:readbuf, w:mutbuf, node:u64, group:u64")
    retcases([(f"group == {g}",f"enum_group_{g}(i, w, node)")for g in spec["groups"]])
    for g,ids in spec["group_literal_ids"].items():
        header("enum_group_"+g,"i:readbuf, w:mutbuf, node:u64")
        if len(ids)>24:
            lines.extend([f"    first = enum_group_{g}_a(i, w, node)","    if first != 0:","        return first",f"    return enum_group_{g}_b(i, w, node)"])
            for suffix,part,start in [("a",ids[:24],1),("b",ids[24:],25)]:
                header(f"enum_group_{g}_{suffix}","i:readbuf, w:mutbuf, node:u64")
                retcases([(f"string_is(i, w, node, {id}) != 0",str(k))for k,id in enumerate(part,start)])
        else:retcases([(f"string_is(i, w, node, {id}) != 0",str(k))for k,id in enumerate(ids,1)])
    return "\n".join(lines)+"\n"
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","runtime","output"):ap.add_argument("--"+n,type=Path,required=True)
    a=ap.parse_args();root=a.runtime.resolve(strict=True);hepta=a.hepta.resolve(strict=True)
    a.output.mkdir(mode=0o700,exist_ok=False)
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=hepta,text=True).strip()==COMPILER
    sys.dont_write_bytecode=True;sys.path.insert(0,str(hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    script=Path(__file__);body_path=script.with_name("rea_evidence_verify_source.py.txt");spec_path=script.with_name("rea_evidence_verify_tables.json")
    captured={str(p):p.read_bytes()for p in (script,body_path,spec_path)}
    spec=json.loads(captured[str(spec_path)]);spec["literals"]={str(k):v for k,v in sorted(((int(k),v)for k,v in spec["literals"].items()))}
    constants={k:int.from_bytes(v,"little")for k,v in {"REQUEST":b"HREVRQ01","RESPONSE":b"HREVRR01","STATE":b"HRAVDW01","VSTATE":b"HREVRW01","NUMBER_REPLY":b"HRJSCR01","DIGEST_REPLY":b"HREGDR01"}.items()}
    constants.update({"K_"+k.upper():i+1 for i,k in enumerate(spec["keys"])})
    code=captured[str(body_path)].decode()+append_tables(spec)
    code=re.sub(r"\b("+"|".join(constants)+r")\b",lambda m:str(constants[m[0]]),code)
    (a.output/"author-input.py.txt").write_text(code)
    nodes=ast.parse(code).body
    assert all(isinstance(n,ast.FunctionDef)for n in nodes)
    names={n.name:"f"+str(i)for i,n in enumerate(nodes)};signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
    total=total_scalar_functions(nodes);functions=[]
    for n in nodes:
        b=Builder(n,names,signatures,total);b.statements(n.body)
        functions.append({"name":names[n.name],"params":[b.param(p)for p in b.params],"returns":[b.returns],"effects":["read","write","trap"],"entry":"b0","blocks":b.blocks})
    doc=compact_authoring_cfg({"schema":"hepta.hia.program.v8","module":"runtime_rea_evidence_verify","functions":functions})
    raw=render_assembly(doc).encode();actual=assemble_program(raw).as_dict();assert actual["functions"]==doc["functions"]
    ops=sum(len(b["ops"])for f in actual["functions"]for b in f["blocks"]);blocks=sum(len(f["blocks"])for f in actual["functions"])
    params=max(len(b["params"])for f in actual["functions"]for b in f["blocks"]);perfn=max(len(f["blocks"])for f in actual["functions"])
    assert ops<=8192 and blocks<=1536 and len(raw)<=1048576 and len(functions)<=128 and params<=16 and perfn<=256,(ops,blocks,len(raw),len(functions),params,perfn)
    meta={"schema":"hepta.runtime.rea-evidence-verify-composition.v1","compiler_commit":COMPILER,"source_bytes":len(raw),"source_sha256":SHA(raw),"aliases":names,"instructions":ops,"blocks":blocks,"max_block_params":params,"max_function_blocks":perfn,"constants":constants,"input_files":{p:{"bytes":len(v),"sha256":SHA(v)}for p,v in captured.items()},"scope":"original general verify_record schema/error order, actual as_f64 and canonical SHA continuations, full streaming errors and exact metadata","owned_value_readonly":True,"native_hia_qualified":False,"unique_json_parser_qualified":False,"public_qualified":False,"whole_runtime_qualified":False}
    (a.output/"rea_evidence_verify.hepta").write_bytes(raw);(a.output/"composition.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    for p,v in captured.items():(a.output/("input-"+Path(p).name)).write_bytes(v)
    assert all(Path(p).read_bytes()==v for p,v in captured.items())
    print(json.dumps({k:meta[k]for k in ("source_bytes","source_sha256","instructions","blocks","max_block_params","max_function_blocks","native_hia_qualified")},sort_keys=True))
if __name__=="__main__":main()
