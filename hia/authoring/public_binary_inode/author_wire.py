#!/usr/bin/env python3
"""Add fixed inode helper6, retaining the complete earlier wire program."""
import argparse,ast,copy,json,sys
from pathlib import Path
sys.dont_write_bytecode=True
def main():
    p=argparse.ArgumentParser()
    for k in ('runtime','hepta','retained','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True);here=Path(__file__).resolve().parent
    sys.path.insert(0,str(root/'authoring/public_publication_v1'));import source_support as support
    api=support.tools(a.hepta.resolve(strict=True));raw=(root/'native/public_upload_wire.hepta').read_bytes()
    comp=json.loads((root/'native/public_upload_wire_composition.json').read_bytes())
    assert raw==(a.retained/'public_upload_wire.hepta').read_bytes() and support.identity(raw)==comp['source']
    old=(a.retained/'public_upload_wire.pseudo').read_text()
    constants={'INVALID':0xffffffff,**{k:support.WORD(v) for k,v in {
        'WIRE_REQUEST':'HRWRQ001','WIRE_RESULT':'HRWRR001','SSH_REQUEST':'HRSSQ001',
        'BOOTSTRAP_RESULT':'HSSBR001','COMMAND_MAGIC':'HSDCMD01','READ_PACKET':'HBRDQ001',
        'INFO_PACKET':'HFRDQ001','MULTI_PACKET':'HMRDQ001','MULTI_TYPED':'HMRPR001',
        'WRITE_PACKET':'HBPWQ001','UPLOAD_PACKET':'HBUPQ001','INODE_PACKET':'HINMAQ01'}.items()}}
    before=api[3](raw).as_dict()
    rebuilt,_,_=support.compile_delta(api,raw,comp['aliases'],old,constants,before['module']);assert rebuilt==raw
    edits=[
        ('kind > 5','kind > 6'),
        ('load(s, 144) != choose(load(s, 8) == 5, 4, choose(load(s, 8) == 4, 3, choose(load(s, 8) == 3, 1, load(s, 8))))',
         'load(s, 144) != choose(load(s, 8) == 6, 5, choose(load(s, 8) == 5, 4, choose(load(s, 8) == 4, 3, choose(load(s, 8) == 3, 1, load(s, 8)))))'),
        ('    total = 64 + frame_size + packet_size\n',
         '    if load(s, 8) == 6:\n        packet_size = 256 + load(s, 88) + load(s, 224) + load(s, 232) + load(s, 240) + load(s, 264) + load(s, 272)\n    total = 64 + frame_size + packet_size\n'),
        ('    if kind == 5:\n        return emit_upload_packet(s, o, at, size)\n',
         '    if kind == 5:\n        return emit_upload_packet(s, o, at, size)\n    if kind == 6:\n        return emit_inode_packet(s, o, at, size)\n')]
    current=old
    for b,c in edits:assert current.count(b)==1,(b,current.count(b));current=current.replace(b,c,1)
    inverse=current
    for b,c in reversed(edits):assert inverse.count(c)==1;inverse=inverse.replace(c,b,1)
    assert inverse==old
    current+='\n'+(here/'wire_inode.pseudo').read_text()
    result,names,proof=support.compile_delta(api,raw,comp['aliases'],current,constants,'runtime_public_inode_wire')
    changed={comp['aliases'][n] for n in ('entry','valid_outer','valid_request','emit_packet')}
    prior={f['name']:f for f in before['functions']};after=api[3](result).as_dict()
    inverse=copy.deepcopy(after);inverse['module']=before['module']
    inverse['functions']=[prior[f['name']] if f['name'] in changed else f for f in after['functions'] if f['name'] in prior]
    assert api[4](inverse).encode()==raw
    oldasm=(root/'asm/public_upload_ssh.S').read_text()
    b='    cmp rax,5\n    ja .Lrsh_start_invalid\n    lea rdi,[rbx+64]';c=b.replace('cmp rax,5','cmp rax,6')
    assert oldasm.count(b)==1;newasm=oldasm.replace(b,c,1);assert newasm.replace(c,b,1)==oldasm
    proof.update(schema='hepta.runtime.public-inode.wire-author.v2',aliases=names,baseline=support.identity(raw),
        whole_original_source_reproduced=True,whole_original_source_inverse=True,edits=edits,
        fixed_helper_kind=6,retained_helpers=[1,2,3,4,5],parent_packet='HINMAQ01',public_route_qualified=False,
        assembly=dict(baseline=support.identity(oldasm.encode()),source=support.identity(newasm.encode()),before=b,after=c,whole_inverse=True))
    a.output.mkdir(parents=True,exist_ok=False)
    for n,b in {'public_inode_wire.hepta':result,'public_inode_wire_composition.json':support.ENCODE(proof),
        'public_inode_wire.pseudo':current.encode(),'public_inode_ssh.S':newasm.encode(),
        'author.py':Path(__file__).read_bytes(),'wire_inode.pseudo':(here/'wire_inode.pseudo').read_bytes()}.items():(a.output/n).write_bytes(b)
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')},sort_keys=True))
if __name__=='__main__':main()
