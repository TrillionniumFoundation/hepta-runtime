# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author a private pure HIA SHA-256 init/update/final callee.

Only the f0 admission/framing function is new. All 23 original functions,
including compression, block delivery, standard padding, and state encoding,
remain complete byte-for-byte HIA functions. No native qualification is claimed.
"""
from pathlib import Path
import argparse, ast, copy, hashlib, json, re, subprocess, sys
COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
SOURCE_SHA = "7a243afcbc912385b61f1c4dfa3ea6ef5bf96d82fca885cf2b1f4bbe91bdb775"
BINDING_SHA = "3dde6775d17522bc4e26fd785931e099137304349d52ba7981fd2dc0c658cd2d"
COMPILER_SHA = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
CANON = lambda x: json.dumps(x, sort_keys=True, separators=(",",":")).encode()

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","runtime","output"):
        ap.add_argument("--"+n,type=Path,required=True)
    a=ap.parse_args()
    a.output.mkdir(mode=0o700,exist_ok=False)
    assert subprocess.check_output(["git","-C",str(a.hepta),"rev-parse","HEAD"],text=True).strip()==COMPILER
    source_path=a.runtime/"native/binary_codec_bulk.hepta"
    binding_path=a.runtime/"native/binary_codec_bulk_private_sha_binding.json"
    pseudo_path=Path(__file__).with_name("rea_sha256_stream_source.py.txt")
    captures={p:p.read_bytes() for p in [source_path,binding_path,pseudo_path,Path(__file__)]}
    original=captures[source_path]; binding_raw=captures[binding_path]
    assert len(original)==65072 and SHA(original)==SOURCE_SHA
    assert len(binding_raw)==2226 and SHA(binding_raw)==BINDING_SHA
    binding=json.loads(binding_raw)
    assert binding["compiler_commit"]==COMPILER and binding["compiler_sha256"]==COMPILER_SHA
    sys.dont_write_bytecode=True
    sys.path.insert(0,str(a.hepta.resolve(strict=True)))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    doc=assemble_program(original).as_dict()
    old=copy.deepcopy(doc["functions"])
    assert len(old)==24 and [f["name"] for f in old]==["f"+str(i) for i in range(24)]
    assert SHA(CANON(old[19]))==binding["function_ir_sha256"]
    for record in binding["word_functions"]:
        assert SHA(CANON(old[int(record["function"][1:])]))==record["function_ir_sha256"]
    body=captures[pseudo_path].decode()
    class Constants(ast.NodeTransformer):
        def visit_Name(self,n):
            if isinstance(n.ctx,ast.Load) and n.id=="REQUEST_MAGIC":
                return ast.copy_location(ast.Constant(int.from_bytes(b"HRSHAQ01","little")),n)
            return n
    nodes=[Constants().visit(n) for n in ast.parse(body).body]
    assert len(nodes)==1 and isinstance(nodes[0],ast.FunctionDef) and nodes[0].name=="entry"
    names={"entry":"f0","valid_state":"f6","import_state":"f7","export_state":"f8",
           "append":"f9","finalize":"f10","digest":"f11","read64":"f13","initialize":"f17"}
    signatures={alias:([p["type"] for p in old[int(name[1:])]["params"]],old[int(name[1:])]["returns"][0]) for alias,name in names.items()}
    node=nodes[0]
    b=Builder(node,names,signatures,total_scalar_functions(nodes));b.statements(node.body)
    new=dict(name="f0",params=[b.param(p) for p in b.params],returns=[b.returns],
             effects=["read","write","trap"],entry="b0",blocks=b.blocks)
    doc["functions"][0]=new
    doc["module"]="hepta_runtime_rea_sha256_stream"
    compacted=compact_authoring_cfg(doc)
    doc["functions"]=[compacted["functions"][0]]+old[1:]
    raw=render_assembly(doc).encode()
    parsed=assemble_program(raw).as_dict()
    assert parsed==doc and parsed["functions"][1:]==old[1:]
    old_text={m[1]:m[0] for m in re.finditer(r"^fn (f[0-9]+)\(.*?^end\n",original.decode(),re.M|re.S)}
    new_text={m[1]:m[0] for m in re.finditer(r"^fn (f[0-9]+)\(.*?^end\n",raw.decode(),re.M|re.S)}
    assert all(new_text["f"+str(j)]==old_text["f"+str(j)] for j in range(1,24))
    fs=parsed["functions"]
    stats={"functions":len(fs),"blocks":sum(len(f["blocks"])for f in fs),
           "operations":sum(len(b["ops"])for f in fs for b in f["blocks"]),
           "max_block_params":max(len(b["params"])for f in fs for b in f["blocks"])}
    assert len(raw)<=1048576 and stats["functions"]<=128 and stats["blocks"]<=1536 and stats["operations"]<=8192 and stats["max_block_params"]<=16
    assert all(len(f["blocks"])<=256 for f in fs)
    expected_pure={"read","write","trap"}
    assert all(set(f["effects"])<=expected_pure for f in fs)
    for p,before in captures.items():assert p.read_bytes()==before
    manifest={"schema":"hepta.runtime.rea-sha256-stream-composition.v1",
      "source_sha256":SHA(raw),"source_bytes":len(raw),"module":doc["module"],**stats,
      "parent_source_sha256":SOURCE_SHA,"parent_binding_sha256":BINDING_SHA,
      "compiler_commit":COMPILER,"compiler_sha256":COMPILER_SHA,
      "request_magic":"HRSHAQ01","state_magic":"HSHA2561","request_header_bytes":24,
      "state_bytes":128,"workspace_bytes":1184,"chunk_limit_bytes":65536,
      "total_counter_type":"u64","max_total_bytes":2305843009213693951,
      "length_domain":"Original SHA-256 standard 64-bit bit-length; total is never narrowed to u32.",
      "retained_exact_functions":{f["name"]:SHA(CANON(f)) for f in old[1:]},
      "retained_whole_function_text_sha256":{n:SHA(t.encode())for n,t in old_text.items()if n!="f0"},
      "generated_functions":["f0"],"source_replay_only":True,"native_qualified":False,
      "matching_source_cold_qualified":False,"whole_runtime_qualified":False,
      "lowering_required_bindings":{"compression":"f19","word_get":"f21","word_put":"f22",
        "reuse_old_absolute_offsets":False,"require_actual_new_whole_image_and_compiler_workspace":True,
        "require_new_function_slices_and_11_byte_prologues":True,
        "original_ir_hashes":{f["name"]:SHA(CANON(f))for f in old if f["name"]in("f19","f21","f22")}},
      "captured_inputs":{str(p):{"bytes":len(v),"sha256":SHA(v)}for p,v in captures.items()}}
    for n,v in [("rea_sha256_stream.hepta",raw),("composition.json",(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()),
                ("author.py",captures[Path(__file__)]),("source.py.txt",captures[pseudo_path]),
                ("original-codec.hepta",original),("original-binding.json",binding_raw)]:
        (a.output/n).open("xb").write(v)
    print(json.dumps({k:manifest[k]for k in ("source_bytes","source_sha256","functions","blocks","operations","max_block_params","native_qualified")}))
if __name__=="__main__":main()
