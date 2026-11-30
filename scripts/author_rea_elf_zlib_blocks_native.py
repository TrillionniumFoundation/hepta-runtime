# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author an explicitly source-bound HIA native lowering of ELF inflate."""
from pathlib import Path
import argparse,ast,copy,hashlib,json,re,subprocess,sys
SHA=lambda b:hashlib.sha256(b).hexdigest()
CANONICAL=lambda x:json.dumps(x,sort_keys=True,separators=(',',':')).encode()
COMPILER='d3e2c90173cf733e42b299d0c4274df4b593a12f'
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','runtime','reference','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    args=ap.parse_args();args.output.mkdir(mode=0o700,exist_ok=False)
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=args.hepta,text=True).strip()==COMPILER
    sys.dont_write_bytecode=True;sys.path.insert(0,str(args.hepta))
    from tools.generate_hia_selfhost import Builder,compact_authoring_cfg,total_scalar_functions
    from hepta.hia_agent_assembly import assemble_program,render_assembly
    root=args.runtime
    bind_raw=(root/'native/rea_elf_zlib_blocks_native_binding.json').read_bytes();binding=json.loads(bind_raw)
    code_raw=(root/'scripts/rea_elf_zlib_blocks_inflate_native_code.json').read_bytes();code=json.loads(code_raw)
    assembly=(root/'scripts/rea_elf_zlib_blocks_inflate_native.S').read_bytes()
    raw_source=(root/'native/rea_elf_zlib_fast.hepta').read_bytes();program=assemble_program(raw_source).as_dict()
    original=(args.reference/'zlib.base.image.bin').read_bytes()
    assert SHA(raw_source)==binding['source_sha256']=='8710f74f5a0ffc5b082cb50f7822ee3975930ecc454eabc898aaa125615821ac'
    assert SHA(original)==binding['image_sha256']=='254a4ffc76de7c9847d53556193f86a11d0d971cbd9384efa67bb626410e8c4d'
    assert len(original)==binding['image_bytes']==149910
    assert binding['compiler_commit']==COMPILER and binding['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
    f=program['functions'][18];assert f['name']==binding['function']=='f18'
    assert SHA(CANONICAL(f))==binding['function_ir_sha256']=='8dee48da2d746baa8d4517eb4710a1229cb2e0eccd32bb416d9c3807c70b5b73'
    assert [p['type']for p in f['params']]==['readbuf','mutbuf','mutbuf']and f['returns']==['u64']
    at,end=binding['function_offset'],binding['function_end']
    assert at==52641 and end==58982 and SHA(original[at:end])==binding['function_image_sha256']
    prologue=original[at:at+11]
    assert prologue.hex()==binding['original_prologue_hex']=='554889e54881ec40080000'
    assert code['binding_sha256']==SHA(bind_raw)
    assert SHA(assembly)==code['assembly_sha256']=='081507d69b7684d9dcb0335613638a6fa75f7b89b2c6d7c5bc578cdfe3db7734'
    native=bytes.fromhex(code['code_hex'])
    assert native==(args.reference/'reference.flat.bin').read_bytes()
    assert len(native)==code['code_bytes']==2993 and SHA(native)==code['code_sha256']=='b0b218bb571dd87d916434769f68e4e1cca02e1c6d56ae46efbc1a0b3d47cffe'
    symbols=code['symbols'];fp=symbols['inflate_fallback_prologue'];fj=symbols['inflate_fallback_jump']
    assert fp==2958 and fj==2969 and native[fp:fj]==b'\x90'*11 and native[fj:fj+5]==b'\xe9'+bytes(4)
    assert SHA(bind_raw)=='96b9633de7c3d12aba70aa5d612e716d95dd5e117c9a816ee4e8414871c4700f'
    assert SHA(code_raw)=='b30c069fa7f349fb801babb62895675a8a087895cb120e7eb55d3089265dfd3f'
    for name,record in binding['dependencies'].items():
        fn=program['functions'][int(record['function'][1:])]
        assert SHA(CANONICAL(fn))==record['function_ir_sha256']
        begin,stop=record['function_offset'],record['function_end']
        assert SHA(original[begin:stop])==record['function_image_sha256']
        if name=='checksum':
            call=symbols['inflate_'+name+'_call'];assert native[call:call+5]==bytes([232])+bytes(4)
    body_path=Path(__file__).with_name('rea_elf_zlib_blocks_native_source.py.txt');body=body_path.read_text()
    constants={'IMAGE_BYTES':len(original),'CODE_BYTES':len(native),'FRAME_MAGIC':int.from_bytes(b'HZBX6401','little'),'FUNCTION_OFFSET':at,'FALLBACK_PROLOGUE':fp,'FALLBACK_JUMP':fj,'CHECKSUM_CALL':symbols['inflate_checksum_call'],'CHECKSUM_OFFSET':binding['dependencies']['checksum']['function_offset']}
    source=re.sub(r'\b('+'|'.join(constants)+r')\b',lambda m:str(constants[m[0]]),body)
    source+='\ndef image_digest_matches(w:mutbuf) -> u64:\n'
    digest=bytes.fromhex(binding['image_sha256'])
    for j in range(8):source+=f"    if get(w, {1024+8*j}) != {int.from_bytes(digest[4*j:4*j+4],'big')}:\n        return 0\n"
    source+='    return 1\n\ndef original_prologue_matches(i:readbuf) -> u64:\n'
    for j,value in enumerate(prologue):source+=f'    if byte(i, {16+at+j}) != {value}:\n        return 0\n'
    source+='    return 1\n\ndef generate_code(o:mutbuf) -> u64:\n'
    chunks=[]
    for offset in range(0,len(native),256):
        name='native_part_'+str(len(chunks));source+=f'    {name}(o)\n';part=native[offset:offset+256]
        text=f'\ndef {name}(o:mutbuf) -> u64:\n'
        for j in range(0,len(part),8):
            word=part[j:j+8]
            if len(word)==8:text+=f"    put(o, {len(original)+offset+j}, {int.from_bytes(word,'little')})\n"
            else:
                for k,value in enumerate(word):text+=f'    store(o, {len(original)+offset+j+k}, {value})\n'
        chunks.append(text+'    return 0\n')
    source+='    return 0\n'+''.join(chunks)
    nodes=ast.parse(source).body;assert all(isinstance(n,ast.FunctionDef)for n in nodes)
    names={n.name:'f'+str(j)for j,n in enumerate(nodes)};signatures={n.name:([p.annotation.id for p in n.args.args],n.returns.id)for n in nodes}
    codec_raw=(root/'native/binary_codec.hepta').read_bytes();assert SHA(codec_raw)=='f58ab824ecb47545f19cd1d0daded9e41fca5457110693677d84e393e3098f23'
    functions={f['name']:f for f in assemble_program(codec_raw).as_dict()['functions']}
    aliases={'sha_init':'f17','sha_compress':'f19','sha_final':'f10','get':'f21','put':'f22'}
    selected=set(aliases.values());pending=list(selected)
    while pending:
        for block in functions[pending.pop()]['blocks']:
            for op in block['ops']:
                if op['op']=='call'and op['attrs']['function']not in selected:
                    selected.add(op['attrs']['function']);pending.append(op['attrs']['function'])
    relocation={name:'f'+str(len(nodes)+j)for j,name in enumerate(sorted(selected,key=lambda n:int(n[1:])))}
    imported=[]
    for old,new in relocation.items():
        fn=copy.deepcopy(functions[old]);fn['name']=new
        for block in fn['blocks']:
            for op in block['ops']:
                if op['op']=='call':op['attrs']['function']=relocation[op['attrs']['function']]
        imported.append(fn)
    for name,target in aliases.items():
        names[name]=relocation[target];signatures[name]=([p['type']for p in functions[target]['params']],functions[target]['returns'][0])
    class Bulk(Builder):
        def expr(self,node):
            if isinstance(node,ast.Call)and isinstance(node.func,ast.Name)and node.func.id=='copy_range':
                values=[self.expr(v)for v in node.args]
                return self.op('buffer.copy_range',values[:2]+[self.cast(v,'usize')for v in values[2:]])
            return super().expr(node)
    authored=[];total=total_scalar_functions(nodes)
    for node in nodes:
        b=Bulk(node,names,signatures,total);b.statements(node.body)
        authored.append({'name':names[node.name],'params':[b.param(p)for p in b.params],'returns':[b.returns],'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks})
    doc=compact_authoring_cfg({'schema':'hepta.hia.program.v8','module':'hepta_runtime_rea_elf_zlib_scalar_x64_lowering','functions':authored+imported})
    doc['functions']=doc['functions'][:len(authored)]+imported
    raw=render_assembly(doc).encode();actual=assemble_program(raw).as_dict()
    assert actual['functions'][len(authored):]==imported
    ops=sum(len(b['ops'])for f in actual['functions']for b in f['blocks']);blocks=sum(len(f['blocks'])for f in actual['functions']);params=max(len(b['params'])for f in actual['functions']for b in f['blocks'])
    assert ops<=8192 and blocks<=1536 and params<=16 and len(raw)<=1048576 and len(actual['functions'])<=128
    info={'schema':'hepta.runtime.rea-elf-zlib-scalar-x64-lowering.v1','compiler_commit':COMPILER,'source_bytes':len(raw),'source_sha256':SHA(raw),'instructions':ops,'blocks':blocks,'max_block_params':params,'functions':len(actual['functions']),'input_binding':binding,'native_code_record_sha256':SHA(code_raw),'assembly_reference_sha256':SHA(assembly),'native_instruction_bytes':len(native),'request_magic':'HZBX6401','product_bytes':len(original)+len(native),'patched_functions':['f18'],'fallback_prologue':fp,'fallback_jump':fj,'imported_codec_source_sha256':SHA(codec_raw),'imported_relocation':relocation,'imported_functions':{n:SHA(CANONICAL(functions[n]))for n in selected},'compiler_changed':False,'product_is_direct_B3_output':False,'product_construction_requires_assembler':False,'private_abi':'The pinned B3 three-view ABI; mapped input/output/workspace views with exclusively owned writable views, disjoint argument and result cells and the SysV clear-direction-flag rule. Arbitrary native pointers and concurrent mutation are outside this ABI.','fallback_guards':'The complete original eleven-byte prologue and unchanged continuation execute for incomplete, wrapping or aliased views and noncanonical inflater state. All shared state is committed at equivalent original phase boundaries before later fallback. Block headers, canonical dense Huffman trees, length repeats and stored bytes use the same native state rules. Fixed tables are reused only after this invocation built them and before any dynamic block. The checksum uses its explicitly bound unchanged HIA callee.','write_contract':'The complete inflater output/workspace and zero-u64 return must equal the original HIA function. The existing 16 KiB chunk delivery, 32 KiB history, bit reader, Adler reductions, error numbers and error ordering are preserved; qualification pending.','qualified':False,'public_worker_qualified':False,'whole_runtime_qualified':False}
    for name,data in [('rea_elf_zlib_blocks_native_lowering.hepta',raw),('author.py',Path(__file__).read_bytes()),('source.py.txt',body_path.read_bytes()),('author-input.py.txt',source.encode()),('input-binding.json',bind_raw),('native-code.json',code_raw)]:
        (args.output/name).write_bytes(data)
    (args.output/'composition.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:info[k]for k in ['source_bytes','source_sha256','instructions','blocks','functions','max_block_params','product_bytes','qualified']}))
if __name__=='__main__':main()
