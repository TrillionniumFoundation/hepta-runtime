#!/usr/bin/env python3
"""Compose bounded HIA SHA updates for the full admitted upload-name domain."""
import argparse,ast,copy,json,re,sys
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent


def main():
    p=argparse.ArgumentParser()
    for key in ('runtime','hepta','source','assembly','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();sys.path.insert(0,str(a.runtime.resolve()/'authoring/public_publication_v1'))
    import source_support as support
    api=support.tools(a.hepta.resolve(strict=True));original=(a.source/'binary_upload_body.hepta').read_bytes()
    assert support.identity(original)==dict(bytes=357220,sha256='ec03a41fa2b7f3a99ec410db9409fdffb493d8535ed06e5a8efe75d7d11f4d28')
    comp=json.loads((a.source/'binary_upload_body_composition.json').read_bytes())
    funcs={}
    for file in (HERE/'body-native-v2/generated_body.pseudo',a.source/'delta.pseudo'):
        text=file.read_text()
        funcs.update({n.name:ast.get_source_segment(text,n)+'\n' for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)})
    edits=[]
    def edit(name,before,after):
        assert funcs[name].count(before)==1,(name,before)
        funcs[name]=funcs[name].replace(before,after);edits.append(dict(function=name,before=before,after=after))
    edit('lock_flow','''    if phase==1:
        put(w,CHILD,CODEC_TAG)''','''    if phase>=4 and phase<=7:
        return hash_stream_flow(o,w)
    if phase==1:
        if get(w,64)>1048576:
            return hash_stream_start(o,w,1,2)
        put(w,416,0)
        put(w,CHILD,CODEC_TAG)''')
    edit('lock_flow','''    if phase==2:
        if result!=64 or get(w,48)!=64 or lower_hex(w,WRITE_REPLY,64)==0:
            return INVALID
        lock_prefix(w,LOCK_NAME)
        copy_within(w,LOCK_NAME+12,WRITE_REPLY,24)''','''    if phase==2:
        digest=WRITE_REPLY
        if get(w,416)==1:
            if result!=32 or get(w,48)!=32:
                return INVALID
            digest=2048
        else:
            if get(w,416)!=0 or result!=64 or get(w,48)!=64:
                return INVALID
        if lower_hex(w,digest,64)==0:
            return INVALID
        lock_prefix(w,LOCK_NAME)
        copy_within(w,LOCK_NAME+12,digest,24)''')
    edit('write_flow','''        if upload_id(w)==0:
            return upload_error(w,1)
        put(w,CHILD,CODEC_TAG)''','''        if upload_id(w)==0:
            return upload_error(w,1)
        if get(w,64)+1+get(w,336)>1048576:
            return hash_stream_start(o,w,2,41)
        put(w,416,0)
        put(w,CHILD,CODEC_TAG)''')
    edit('write_flow','''    if phase==41:
        if result!=64 or get(w,48)!=64 or lower_hex(w,WRITE_REPLY,64)==0:
            return INVALID
        upload_prefix(w,TEMP_NAME)
        copy_within(w,TEMP_NAME+14,WRITE_REPLY,64)''','''    if phase==41:
        digest=WRITE_REPLY
        if get(w,416)==2:
            if result!=32 or get(w,48)!=32:
                return INVALID
            digest=2048
        else:
            if get(w,416)!=0 or result!=64 or get(w,48)!=64:
                return INVALID
        if lower_hex(w,digest,64)==0:
            return INVALID
        upload_prefix(w,TEMP_NAME)
        copy_within(w,TEMP_NAME+14,digest,64)''')
    delta=funcs['lock_flow']+'\n'+funcs['write_flow']+'\n'+(HERE/'hash_stream.pseudo').read_text()
    constants=dict(comp['constants'],SHA_STATE_TAG=int.from_bytes(b'HSHA2561','little'))
    expanded=re.sub(r'\b('+ '|'.join(map(re.escape,constants))+r')\b',lambda m:str(constants[m[0]]),delta)
    raw,aliases,proof=support.compile_delta(api,original,comp['aliases'],expanded,{},'binary_upload_body_314_streamed_names')
    before=api[3](original).as_dict();after=api[3](raw).as_dict();old={f['name']:f for f in before['functions']}
    changed={comp['aliases'][name] for name in ('lock_flow','write_flow')}
    assert {f['name'] for f in after['functions'] if f['name'] in old and f!=old[f['name']]}==changed
    inverse=copy.deepcopy(after);inverse['module']=before['module'];inverse['functions']=[old[f['name']] if f['name'] in changed else f for f in after['functions'] if f['name'] in old]
    assert api[4](inverse).encode()==original
    assembly=a.assembly.read_text()
    assert support.identity(assembly.encode())==dict(bytes=35786,sha256='55aef43de3953cf2a184afcd0044f3ea592f6cb3c8706861977b68f792133589')
    old_asm='''    cmp qword ptr [rbp+72], 2
    jne .Lbu_invoke_failed
    mov rax, [r12+416]
    mov [r12+320], rax
    mov qword ptr [r12+328], 64
    mov qword ptr [r12+336], 1184
    jmp .Lbu_child_direct_buffers
'''
    new_asm='''    mov rax, [r12+416]
    mov [r12+320], rax
    mov qword ptr [r12+336], 1184
    mov rax, [rbp+72]
    cmp rax, 2
    je .Lbu_child_sha_once
    cmp rax, 3
    je .Lbu_child_sha_init
    cmp rax, 4
    je .Lbu_child_sha_update
    cmp rax, 5
    jne .Lbu_invoke_failed
    cmp qword ptr [rbp+56], 152
    jne .Lbu_invoke_failed
    mov qword ptr [r12+328], 32
    jmp .Lbu_child_direct_buffers
.Lbu_child_sha_init:
    cmp qword ptr [rbp+56], 24
    jne .Lbu_invoke_failed
    mov qword ptr [r12+328], 128
    jmp .Lbu_child_direct_buffers
.Lbu_child_sha_update:
    cmp qword ptr [rbp+56], 152
    jb .Lbu_invoke_failed
    cmp qword ptr [rbp+56], 1048728
    ja .Lbu_invoke_failed
    mov qword ptr [r12+328], 128
    jmp .Lbu_child_direct_buffers
.Lbu_child_sha_once:
    cmp qword ptr [rbp+56], 1048600
    ja .Lbu_invoke_failed
    mov qword ptr [r12+328], 64
    jmp .Lbu_child_direct_buffers
'''
    assert assembly.count(old_asm)==1
    current=assembly.replace(old_asm,new_asm);assert current.replace(new_asm,old_asm)==assembly
    proof.update(schema='hepta.runtime.upload-streamed-name-hash.author.v1',aliases=aliases,constants=constants,
        baseline=support.identity(original),explicit_edits=edits,whole_original_inverse=True,
        changed_functions=['lock_flow','write_flow'],new_functions=['hash_stream_start','hash_stream_flow'],
        per_update_bound=1048576,complete_name_digest_preserved=True,old_codec_limit_unchanged=True,
        assembly={'baseline':support.identity(assembly.encode()),'source':support.identity(current.encode()),
                  'before':old_asm,'after':new_asm,'whole_original_inverse':True},executed=False,public_route=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'binary_upload_body.hepta').write_bytes(raw)
    (a.output/'binary_upload_body_composition.json').write_bytes(support.ENCODE(proof))
    (a.output/'binary_upload_body_callable.S').write_text(current)
    (a.output/'delta.pseudo').write_text(delta);(a.output/'author.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')}))


if __name__=='__main__':main()
