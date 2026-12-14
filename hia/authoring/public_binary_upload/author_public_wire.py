#!/usr/bin/env python3
"""Add one fixed upload helper while reproducing the complete original I/O wire."""
import argparse,ast,copy,json,sys
from pathlib import Path
sys.dont_write_bytecode=True


def main():
    p=argparse.ArgumentParser()
    for name in ('runtime','hepta','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True)
    sys.path.insert(0,str(root/'authoring/public_publication_v1'));import source_support as support
    api=support.tools(a.hepta.resolve(strict=True))
    raw=(root/'native/public_io_wire.hepta').read_bytes()
    comp=json.loads((root/'native/public_io_wire_composition.json').read_bytes())
    prior=(root/'authoring/public_read/wire.pseudo').read_text()
    old_edits=[('kind < 1 or kind > 3','kind < 1 or kind > 4'),
        ('load(s,144)!=choose(load(s,8)==3,1,load(s,8))','load(s,144)!=choose(load(s,8)==4,3,choose(load(s,8)==3,1,load(s,8)))'),
        ('    packet_size=96+load(s,88)+load(s,224)+load(s,240)\n','    packet_size=96+load(s,88)+load(s,224)+load(s,240)\n    if load(s,8)==4:\n        packet_size=packet_size+load(s,232)\n'),
        ('    if kind==3:\n        return emit_multi_packet(s,o,at,size)\n','    if kind==3:\n        return emit_multi_packet(s,o,at,size)\n    if kind==4:\n        return emit_write_packet(s,o,at,size)\n')]
    for before,after in old_edits:
        assert prior.count(before)==1;prior=prior.replace(before,after)
    selected={'entry','valid_outer','valid_request','emit_packet'}
    def select(text):
        nodes=[n for n in ast.parse(text).body if n.name in selected]
        assert {n.name for n in nodes}==selected
        return ast.unparse(ast.Module(body=nodes,type_ignores=[]))+'\n'
    constants={'INVALID':0xffffffff,**{name:support.WORD(value) for name,value in {
        'WIRE_REQUEST':'HRWRQ001','WIRE_RESULT':'HRWRR001','SSH_REQUEST':'HRSSQ001',
        'BOOTSTRAP_RESULT':'HSSBR001','COMMAND_MAGIC':'HSDCMD01','READ_PACKET':'HBRDQ001',
        'INFO_PACKET':'HFRDQ001','MULTI_PACKET':'HMRDQ001','MULTI_TYPED':'HMRPR001','WRITE_PACKET':'HBPWQ001'}.items()}}
    # This guard reproduces every already-installed wire function, not just a pin.
    rebuilt,_,_=support.compile_delta(api,raw,comp['aliases'],select(prior)+(root/'authoring/public_binary_write/wire_write.pseudo').read_text(),constants,'runtime_public_io_wire')
    assert rebuilt==raw,'whole original four-helper wire regeneration differs'
    edits=[('kind < 1 or kind > 4','kind < 1 or kind > 5'),
        ('load(s,144)!=choose(load(s,8)==4,3,choose(load(s,8)==3,1,load(s,8)))','load(s,144)!=choose(load(s,8)==5,4,choose(load(s,8)==4,3,choose(load(s,8)==3,1,load(s,8))))'),
        ('    if load(s,8)==3:\n        packet_size=80+load(s,88)+load(s,192)\n','    if load(s,8)==3:\n        packet_size=80+load(s,88)+load(s,192)\n    if load(s,8)==5:\n        packet_size=176+load(s,88)+load(s,224)+load(s,232)+load(s,240)+load(s,248)+load(s,256)\n'),
        ('    if kind==4:\n        return emit_write_packet(s,o,at,size)\n','    if kind==4:\n        return emit_write_packet(s,o,at,size)\n    if kind==5:\n        return emit_upload_packet(s,o,at,size)\n')]
    current=prior
    for before,after in edits:
        assert current.count(before)==1;current=current.replace(before,after)
    inverse=current
    for before,after in reversed(edits):
        assert inverse.count(after)==1;inverse=inverse.replace(after,before)
    assert inverse==prior
    upload='''def emit_upload_packet(s:readbuf,o:mutbuf,at:u64,size:u64) -> u64:
    root=load(s,88)
    path=load(s,224)
    data=load(s,232)
    expected=load(s,240)
    identity=load(s,248)
    digest=load(s,256)
    mask=load(s,160)
    clear(o,at,176)
    put(o,at,UPLOAD_PACKET)
    put(o,at+8,1)
    put(o,at+24,load(s,152))
    put(o,at+32,root)
    put(o,at+40,path)
    put(o,at+48,expected)
    put(o,at+56,data)
    put(o,at+64,choose((mask&16)!=0,1,0))
    put(o,at+72,identity)
    put(o,at+80,digest)
    put(o,at+88,size-176)
    put(o,at+96,load(s,176))
    put(o,at+104,load(s,192))
    put(o,at+112,choose((mask&512)!=0,1,0)|choose((mask&2048)!=0,2,0)|choose((mask&8)!=0,4,0)|choose((mask&64)!=0,8,0))
    copy_range(o,s,at+176,128+load(s,80),root)
    source=384+load(s,216)
    target=at+176+root
    copy_range(o,s,target,source,path)
    copy_range(o,s,target+path,source+path+data,expected)
    copy_range(o,s,target+path+expected,source+path,data)
    copy_range(o,s,target+path+expected+data,source+path+data+expected,identity+digest)
    return 0
'''
    pseudo=select(current)+upload;constants['UPLOAD_PACKET']=support.WORD('HBUPQ001')
    result,names,proof=support.compile_delta(api,raw,comp['aliases'],pseudo,constants,'runtime_public_upload_wire')
    before=api[3](raw).as_dict();after=api[3](result).as_dict();old={f['name']:f for f in before['functions']}
    changed={comp['aliases'][name] for name in selected}
    inverse=copy.deepcopy(after);inverse['module']=before['module']
    inverse['functions']=[old[f['name']] if f['name'] in changed else f for f in after['functions'] if f['name'] in old]
    assert api[4](inverse).encode()==raw
    assembly=(root/'asm/public_io_ssh.S').read_text()
    anchor='    cmp rax,4\n    ja .Lrsh_start_invalid\n    lea rdi,[rbx+64]'
    replacement=anchor.replace('cmp rax,4','cmp rax,5')
    assert assembly.count(anchor)==1;new_asm=assembly.replace(anchor,replacement)
    assert new_asm.replace(replacement,anchor)==assembly
    proof.update(schema='hepta.runtime.public-upload-wire.author.v1',aliases=names,baseline=support.identity(raw),
        whole_original_native_regeneration=True,whole_original_native_inverse=True,pseudo_edits=edits,
        fixed_helper_kind=5,parent_packet='HBUPQ001',retained_helper_kinds=[1,2,3,4],
        original_environment_argv_deadline_unchanged=True,
        assembly={'baseline':support.identity(assembly.encode()),'source':support.identity(new_asm.encode()),'whole_original_inverse':True,
                  'before':anchor,'after':replacement},public_route_qualified=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'public_upload_wire.hepta').write_bytes(result)
    (a.output/'public_upload_wire_composition.json').write_bytes(support.ENCODE(proof))
    (a.output/'public_upload_wire.pseudo').write_text(pseudo)
    (a.output/'public_upload_ssh.S').write_text(new_asm)
    (a.output/'author.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')}))


if __name__=='__main__':main()
