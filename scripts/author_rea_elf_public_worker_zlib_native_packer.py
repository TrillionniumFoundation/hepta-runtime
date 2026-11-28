# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Development author of the HIA producer for a public native ELF worker image.

Only the fixed syscall/call-ABI dispatcher and ELF container bytes are emitted
as constants. The six actual HIA program images arrive as a sealed byte packet
whose complete payload SHA256 is checked by the unchanged linked HIA codec.
No assembler participates in product construction.
"""
from pathlib import Path
import argparse,ast,copy,hashlib,json,subprocess,sys
SHA=lambda b:hashlib.sha256(b).hexdigest()
COMPILER="d3e2c90173cf733e42b299d0c4274df4b593a12f"
CODEC="f58ab824ecb47545f19cd1d0daded9e41fca5457110693677d84e393e3098f23"

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in("hepta","runtime","reference","output"):ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args();root=args.runtime.resolve(strict=True);hepta=args.hepta.resolve(strict=True);reference=args.reference.resolve(strict=True);args.output.mkdir(mode=0o700,exist_ok=False)
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=hepta,text=True).strip()==COMPILER
    sys.dont_write_bytecode=True;sys.path.insert(0,str(hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    code_path=root/"scripts/rea_elf_public_worker_zlib_native_code.json";code_raw=code_path.read_bytes();meta=json.loads(code_raw)
    assembly=(root/"scripts/rea_elf_public_worker.S").read_bytes();assert SHA(assembly)==meta["assembly_sha256"] and len(assembly)==meta["assembly_bytes"]
    flat=(reference/"reference.flat.bin").read_bytes();product=(reference/"reference.public-worker").read_bytes();packet=(reference/"producer-input.bin").read_bytes()
    assert len(flat)==meta["flat_bytes"]and SHA(flat)==meta["flat_sha256"]
    assert len(product)==meta["product_bytes"]and SHA(product)==meta["product_sha256"]
    assert product==bytes.fromhex(meta["elf_header_hex"])+flat
    assert len(packet)==meta["input_bytes"]and SHA(packet)==meta["input_sha256"]and SHA(packet[24:])==meta["input_payload_sha256"]
    assert product[256:256+meta["mechanical_bytes"]]==bytes.fromhex(meta["mechanical_hex"])
    spans=[];at=0
    for item in sorted(meta["modules"],key=lambda row:row["output_offset"]):
        start=item["output_offset"];n=item["image_bytes"]
        assert SHA(product[start:start+n])==item["image_sha256"]
        assert packet[item["input_offset"]:item["input_offset"]+n]==product[start:start+n]
        if at<start:spans.append((at,product[at:start]))
        at=start+n
    if at<len(product):spans.append((at,product[at:]))
    assert sum(len(raw)for _,raw in spans)==meta["product_bytes"]-sum(row["image_bytes"]for row in meta["modules"])
    codec_raw=(root/"native/binary_codec.hepta").read_bytes();assert SHA(codec_raw)==CODEC
    originals=assemble_program(codec_raw).as_dict()["functions"];assert originals[0]["name"]=="f0"
    body="def entry(i:readbuf, o:mutbuf, w:mutbuf) -> u32:\n"
    body+=f"    if length(i) != {len(packet)}:\n        return 4294967295\n"
    body+=f"    if length(o) < {len(product)} or length(w) < 1184:\n        return 4294967294\n"
    body+="    result = codec(i, o, w)\n    if result != 32:\n        return 4294967295\n"
    expected=bytes.fromhex(meta["input_payload_sha256"])
    for start in range(0,32,8):body+=f"    if get(o, {start}) != {int.from_bytes(expected[start:start+8],'little')}:\n        return 4294967295\n"
    body+=f"    fill_range(o, 0, {len(product)}, 0)\n"
    chunks=[]
    for offset,raw in spans:
        for start in range(0,len(raw),512):
            part=raw[start:start+512];name="part_"+str(len(chunks));text=f"def {name}(o:mutbuf) -> u64:\n";position=0
            while position+8<=len(part):
                text+=f"    put(o, {offset+start+position}, {int.from_bytes(part[position:position+8],'little')})\n";position+=8
            while position<len(part):
                text+=f"    store(o, {offset+start+position}, {part[position]})\n";position+=1
            text+="    return 0\n";chunks.append(text);body+=f"    {name}(o)\n"
    for item in meta["modules"]:body+=f"    copy_range(o, i, {item['output_offset']}, {item['input_offset']}, {item['image_bytes']})\n"
    body+=f"    return {len(product)}\n\n"
    helpers="""def get(w:mutbuf, at:u64) -> u64:
    return byte(w, at) | (byte(w, at + 1) << 8) | (byte(w, at + 2) << 16) | (byte(w, at + 3) << 24) | (byte(w, at + 4) << 32) | (byte(w, at + 5) << 40) | (byte(w, at + 6) << 48) | (byte(w, at + 7) << 56)

def put(w:mutbuf, at:u64, value:u64) -> u64:
    store(w, at, value & 255)
    store(w, at + 1, (value >> 8) & 255)
    store(w, at + 2, (value >> 16) & 255)
    store(w, at + 3, (value >> 24) & 255)
    store(w, at + 4, (value >> 32) & 255)
    store(w, at + 5, (value >> 40) & 255)
    store(w, at + 6, (value >> 48) & 255)
    store(w, at + 7, value >> 56)
    return 0
"""
    body+="\n\n".join(chunks)+"\n\n"+helpers
    nodes=ast.parse(body).body;assert all(isinstance(n,ast.FunctionDef)for n in nodes)
    names={n.name:"f"+str(j)for j,n in enumerate(nodes)};signatures={n.name:([a.annotation.id for a in n.args.args],n.returns.id)for n in nodes}
    relocation={f["name"]:"f"+str(len(nodes)+j)for j,f in enumerate(originals)};names["codec"]=relocation["f0"];signatures["codec"]=(["readbuf","mutbuf","mutbuf"],"u32")
    class Bound(Builder):
        def expr(self,node):
            if isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id=="codec":
                return self.cast(self.op("call",[self.expr(v)for v in node.args],"u32",function=self.names["codec"]),"u64")
            if isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id=="copy_range":
                values=[self.expr(arg)for arg in node.args];return self.op("buffer.copy_range",values[:2]+[self.cast(v,"usize")for v in values[2:]])
            return super().expr(node)
    total=total_scalar_functions(nodes);functions=[]
    for node in nodes:
        builder=Bound(node,names,signatures,total);builder.statements(node.body);functions.append({"name":names[node.name],"params":[builder.param(p)for p in builder.params],"returns":[builder.returns],"effects":["read","write","trap"],"entry":"b0","blocks":builder.blocks})
    linked=[]
    for source in originals:
        function=copy.deepcopy(source);function["name"]=relocation[function["name"]]
        for block in function["blocks"]:
            for op in block["ops"]:
                if op["op"]=="call":op["attrs"]["function"]=relocation[op["attrs"]["function"]]
        linked.append(function)
    doc=compact_authoring_cfg({"schema":"hepta.hia.program.v8","module":"hepta_runtime_rea_elf_public_worker_zlib_native_packer","functions":functions+linked})
    doc["functions"]=doc["functions"][:len(functions)]+linked
    raw=render_assembly(doc).encode();actual=assemble_program(raw).as_dict();assert actual["functions"][len(functions):]==linked
    inverse={new:old for old,new in relocation.items()};restored=[]
    for source in actual["functions"][len(functions):]:
        function=copy.deepcopy(source);function["name"]=inverse[function["name"]]
        for block in function["blocks"]:
            for op in block["ops"]:
                if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
        restored.append(function)
    assert restored==originals
    operations=sum(len(b["ops"])for f in actual["functions"]for b in f["blocks"]);blocks=sum(len(f["blocks"])for f in actual["functions"]);maxparams=max(len(b["params"])for f in actual["functions"]for b in f["blocks"]);maxblocks=max(len(f["blocks"])for f in actual["functions"])
    assert operations<=8192 and blocks<=1536 and len(actual["functions"])<=128 and len(raw)<=1048576 and maxparams<=16 and maxblocks<=256,(operations,blocks,maxparams,maxblocks)
    composition={"schema":"hepta.runtime.rea-elf-public-worker-packer.v1","compiler_commit":COMPILER,"source_bytes":len(raw),"source_sha256":SHA(raw),"instructions":operations,"blocks":blocks,"functions":len(actual["functions"]),"max_block_params":maxparams,"max_function_blocks":maxblocks,"codec_source_sha256":CODEC,"codec_functions_unchanged_except_linkage":True,"codec_linkage":relocation,"code_record_sha256":SHA(code_raw),"assembly_sha256":SHA(assembly),"non_module_spans":[{"offset":offset,"bytes":len(data),"sha256":SHA(data),"hex":data.hex()}for offset,data in spans],"modules":meta["modules"],"input_bytes":len(packet),"input_sha256":SHA(packet),"input_payload_sha256":SHA(packet[24:]),"product_bytes":len(product),"product_sha256":SHA(product),"input_profile_bytes":536870912,"product_construction_requires_assembler":False,"product_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
    policy_raw=(root/"scripts/rea_elf_public_worker_syscall_policy.json").read_bytes()
    assert SHA(policy_raw)==meta["syscall_policy_sha256"]
    composition["syscall_policy_sha256"]=SHA(policy_raw)
    composition["original_resource_limits"]=json.loads(policy_raw)
    composition["parent_wall_milliseconds"]=30000
    composition["entry_symbol_offsets"]=meta["symbols"]
    composition["max_worker_reply_bytes"]=3288334336
    for name,data in[("author.py",Path(__file__).read_bytes()),("author-input.py.txt",body.encode()),("mechanical-code.json",code_raw),("original-codec.hepta",codec_raw),("rea_elf_public_worker_zlib_native_packer.hepta",raw),("composition.json",(json.dumps(composition,sort_keys=True,indent=2)+"\n").encode())]:(args.output/name).write_bytes(data)
    assert code_path.read_bytes()==code_raw and (root/"native/binary_codec.hepta").read_bytes()==codec_raw
    print(json.dumps({k:composition[k]for k in("source_bytes","source_sha256","instructions","blocks","functions","max_block_params","product_bytes","product_sha256","public_worker_qualified")}),flush=True)
if __name__=="__main__":main()
