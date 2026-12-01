# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the exact-bound private HIA Value decoder lowering."""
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
    root=args.runtime;ref=args.reference
    captured={name:(ref/name).read_bytes()for name in ('binding.json','native-code.json','rea_value_decode_native.S','rea_value_decode.hepta','decode.base.image.bin','reference.flat.bin','compiler-workspace.full.bin')}
    bind_raw=captured['binding.json'];binding=json.loads(bind_raw)
    code_raw=captured['native-code.json'];code=json.loads(code_raw)
    assembly=captured['rea_value_decode_native.S'];raw_source=captured['rea_value_decode.hepta']
    original=captured['decode.base.image.bin'];program=assemble_program(raw_source).as_dict()
    assert SHA(raw_source)==binding['source_sha256']=='7149d4eec320169e985a17f6e9c78f09832a401b178a1afee0df256cd28400e9'
    assert SHA(original)==binding['image_sha256']=='418e4b2afd87e247ba081aaa2cead1856a62ad78a89c635d96d6e00297b8b2b1'
    assert len(original)==binding['image_bytes']==167648
    assert binding['compiler_commit']==COMPILER and binding['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
    assert SHA(captured['compiler-workspace.full.bin'])==binding['compiler_workspace_sha256']=='081ee50ba4b6a27dfee7d2f6408b8e74b0cee367a8520411906982b7647178f2'
    assert SHA(bind_raw)==code['binding_sha256']=='5a729ac189d4f065e3b06027165c0eb463a421e6b7bdf08b4d81f0664f1f1647'
    assert SHA(assembly)==code['assembly_sha256']=='ae7550b33232836baf39ed102bd4ee7bd902c7e4f83d523b6eaefa66d04dac02'
    native=bytes.fromhex(code['code_hex'])
    assert native==captured['reference.flat.bin'] and len(native)==code['code_bytes']==1203 and SHA(native)==code['code_sha256']=='cced1b2728b295b360abbcdb57ffec245882b7eebd0a8db2f1ce6e04bdd4e725'
    symbols=code['symbols'];records=binding['functions']
    for name,row in records.items():
        f=program['functions'][int(row['function'][1:])]
        assert f['name']==row['function'] and SHA(CANONICAL(f))==row['function_ir_sha256']
        at,end=row['function_offset'],row['function_end']
        assert SHA(original[at:end])==row['function_image_sha256']
        assert original[at:at+11].hex()==row['original_prologue_hex']
        assert [p['type']for p in f['params']]==row['parameter_types'] and f['returns']==row['returns']
    assert records['drive']['parameter_types']==['mutbuf','mutbuf'] and records['drive']['returns']==['u32']
    assert records['load']['parameter_types']==['readbuf','u64'] and records['put']['parameter_types']==['mutbuf','u64','u64']
    source='''def entry(i:readbuf, o:mutbuf, w:mutbuf) -> u32:
    if length(i) != IMAGE_BYTES + 16:
        return 4294967295
    if read64(i, 0) != FRAME_MAGIC or read64(i, 8) != IMAGE_BYTES:
        return 4294967295
    if length(w) < 1184 or length(o) < IMAGE_BYTES + CODE_BYTES:
        return 4294967294
    sha_init(w)
    append_image(i, w)
    sha_final(w)
    if image_digest_matches(w) == 0 or original_prologue_matches(i) == 0:
        return 4294967295
    copy_range(o, i, 0, 16, IMAGE_BYTES)
    generate_code(o)
'''
    relocations=[]
    for name in ('grammar','literal','number','string','finish','restore','publish'):
        key='restore_context'if name=='restore'else name
        call=symbols['drive_'+name+'_call'];assert native[call:call+5]==b'\xe8'+bytes(4)
        value=(records[key]['function_offset']-(len(original)+call+5))&0xffffffff
        source+=f'    write32(o, {len(original)+call+1}, {value})\n'
        relocations.append({'kind':'call','at':len(original)+call,'target':records[key]['function_offset'],'dependency':key})
    for name in ('drive','load','put'):
        row=records[name];at=row['function_offset'];fp=symbols[name+'_fallback_prologue'];fj=symbols[name+'_fallback_jump']
        assert fj==fp+11 and native[fp:fj]==b'\x90'*11 and native[fj:fj+5]==b'\xe9'+bytes(4)
        target=len(original)+symbols['decode_'+name]
        source+=f'    copy_range(o, i, {len(original)+fp}, {16+at}, 11)\n'
        source+=f'    write32(o, {len(original)+fj+1}, {(at+11-(len(original)+fj+5))&0xffffffff})\n'
        source+=f'    store(o, {at}, 233)\n    write32(o, {at+1}, {target-at-5})\n'
        for j in range(5,11):source+=f'    store(o, {at+j}, 144)\n'
        relocations.extend([{'kind':'fallback','at':len(original)+fj,'target':at+11,'prologue_at':len(original)+fp,'original_at':at},{'kind':'entry','at':at,'target':target,'function':row['function']}])
    source+='    return IMAGE_BYTES + CODE_BYTES\n\n'
    source+=Path(__file__).with_name('rea_value_decode_stage_source.py.txt').read_text()
    constants={'IMAGE_BYTES':len(original),'CODE_BYTES':len(native),'FRAME_MAGIC':int.from_bytes(b'HVDX6401','little')}
    source=re.sub(r'\b('+'|'.join(constants)+r')\b',lambda m:str(constants[m[0]]),source)
    source+='\ndef image_digest_matches(w:mutbuf) -> u64:\n'
    digest=bytes.fromhex(binding['image_sha256'])
    for j in range(8):source+=f"    if get(w, {1024+8*j}) != {int.from_bytes(digest[4*j:4*j+4],'big')}:\n        return 0\n"
    source+='    return 1\n\ndef original_prologue_matches(i:readbuf) -> u64:\n'
    for name in ('drive','load','put'):
        at=records[name]['function_offset']
        for j,value in enumerate(original[at:at+11]):source+=f'    if byte(i, {16+at+j}) != {value}:\n        return 0\n'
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
    doc=compact_authoring_cfg({'schema':'hepta.hia.program.v8','module':'hepta_runtime_rea_value_decode_x64_lowering','functions':authored+imported})
    doc['functions']=doc['functions'][:len(authored)]+imported
    raw=render_assembly(doc).encode();actual=assemble_program(raw).as_dict()
    assert actual['functions'][len(authored):]==imported
    ops=sum(len(b['ops'])for f in actual['functions']for b in f['blocks']);blocks=sum(len(f['blocks'])for f in actual['functions']);params=max(len(b['params'])for f in actual['functions']for b in f['blocks'])
    assert ops<=8192 and blocks<=1536 and params<=16 and len(raw)<=1048576 and len(actual['functions'])<=128
    info={'schema':'hepta.runtime.rea-value-decode-x64-lowering.v1','compiler_commit':COMPILER,'source_bytes':len(raw),'source_sha256':SHA(raw),'instructions':ops,'blocks':blocks,'max_block_params':params,'functions':len(actual['functions']),'input_binding':binding,'native_code_record_sha256':SHA(code_raw),'assembly_reference_sha256':SHA(assembly),'native_instruction_bytes':len(native),'request_magic':'HVDX6401','product_bytes':len(original)+len(native),'patched_functions':['f1','f37','f38'],'relocations':relocations,'imported_codec_source_sha256':SHA(codec_raw),'imported_relocation':relocation,'imported_functions':{n:SHA(CANONICAL(functions[n]))for n in selected},'compiler_changed':False,'product_is_direct_B3_output':False,'product_construction_requires_assembler':False,'private_abi':'The pinned B3 two-view drive ABI; mapped mutable output and workspace with separate immutable argument and result cells. The canonical drive fast path proves all ranges disjoint and nonwrapping. The exact word helper ABI admits complete in-bounds eight-byte reads and writes.','fallback_guards':'Incomplete or aliased drive views and noncanonical input-chunk bounds take the original eleven-byte prologue and continuation. Ordinary non-key ASCII, complete simple escapes and complete non-surrogate Unicode escapes are batched only inside a validated copied chunk and arena extent. All other bytes use unchanged original callees; finalization, context restoration and publication retain their exact ordering. Short or wrapping word access uses the original byte loop, including partial writes and SIGILL.','write_contract':'Return, complete output and complete workspace must match original HIA at every accepted continuation. No external feed, reserve, EOF, numeric-child, nesting, deadline or public input limit changes.','qualified':False,'complete_value_qualified':False,'public_parent_qualified':False,'whole_runtime_qualified':False}
    for name,data in [('rea_value_decode_native_lowering.hepta',raw),('author.py',Path(__file__).read_bytes()),('source.py.txt',Path(__file__).with_name('rea_value_decode_stage_source.py.txt').read_bytes()),('author-input.py.txt',source.encode()),('input-binding.json',bind_raw),('native-code.json',code_raw)]:
        (args.output/name).write_bytes(data)
    (args.output/'composition.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
    for name,raw_before in captured.items():assert (ref/name).read_bytes()==raw_before,name
    print(json.dumps({k:info[k]for k in ['source_bytes','source_sha256','instructions','blocks','functions','max_block_params','product_bytes','qualified']}))
if __name__=='__main__':main()
