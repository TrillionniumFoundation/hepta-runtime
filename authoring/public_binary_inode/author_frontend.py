#!/usr/bin/env python3
"""Derive the inode route from the exact retained public207 frontend."""
import argparse,ast,copy,json,sys
from pathlib import Path
sys.dont_write_bytecode=True

def main():
    p=argparse.ArgumentParser()
    for n in ('runtime','hepta','retained','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True)
    sys.path.insert(0,str(root/'authoring/public_publication_v1'));import source_support as support
    api=support.tools(a.hepta.resolve(strict=True))
    raw=(root/'native/public_upload_frontend.hepta').read_bytes()
    comp=json.loads((root/'native/public_upload_frontend_composition.json').read_bytes())
    assert raw==(a.retained/'public_upload_frontend.hepta').read_bytes() and support.identity(raw)==comp['source']
    old=(a.retained/'public_upload_frontend.pseudo').read_text()
    constants={k:support.WORD(v) for k,v in {
        'INFO_WORD':'file_inf','READ_WORD':'binary_r','WRITE_WORD':'binary_w',
        'HEALTH_WORD':'host_hea','MULTI_WORD0':'read_mul','MULTI_WORD1':'tiple_fi',
        'MULTI_REQUEST':'HRDMQ002','READ_REQUEST':'HRDRQ002','WRITE_REQUEST':'HBWWQ002',
        'HEALTH_REQUEST':'HHGWQ002','WEIGHT_WORD0':'weight_p','WEIGHT_WORD1':'profiles',
        'WEIGHT_REQUEST':'HWPGQ002','REA_WORD0':'rea_stat','REA_WORD1':'ic_profi',
        'REA_REQUEST':'HRPGQ002','UPLOAD_WORD0':'binary_u','UPLOAD_WORD1':'y_upload',
        'UPLOAD_REQUEST':'HBUWQ002','INODE_WORD0':'binary_p','INODE_WORD1':'atch_ino',
        'INODE_REQUEST':'HBIWQ002'}.items()}
    before=api[3](raw).as_dict()
    rebuilt,_,_=support.compile_delta(api,raw,comp['aliases'],old,constants,before['module'])
    assert rebuilt==raw
    edits=[
        ('    if size==19:\n','    if size==18:\n        kind=choose(get(w,at)==INODE_WORD0,22,0)*choose(get(w,at+8)==INODE_WORD1,1,0)*choose(byte(w,at+16)==100,1,0)*choose(byte(w,at+17)==101,1,0)\n    if size==19:\n'),
        ('get(w,112)<=21:','get(w,112)<=22:'),
        ('    return choose(get(w,112)==21,UPLOAD_REQUEST,','    return choose(get(w,112)==22,INODE_REQUEST,choose(get(w,112)==21,UPLOAD_REQUEST,'),
        ('WRITE_REQUEST,READ_REQUEST))))))\n','WRITE_REQUEST,READ_REQUEST)))))))\n'),
        ('((get(w,48)>=17 and get(w,48)<=18) or get(w,48)==21)','((get(w,48)>=17 and get(w,48)<=18) or get(w,48)==21 or get(w,48)==22)')]
    current=old
    for b,c in edits:
        assert current.count(b)==1,(b,current.count(b));current=current.replace(b,c,1)
    inverse=current
    for b,c in reversed(edits):
        assert inverse.count(c)==1;inverse=inverse.replace(c,b,1)
    assert inverse==old
    result,names,proof=support.compile_delta(api,raw,comp['aliases'],current,constants,'runtime_public_inode_frontend')
    changed={comp['aliases'][n] for n in ('tool_kind','prepare','binary_request_magic','after_tool')}
    prior={f['name']:f for f in before['functions']};after=api[3](result).as_dict()
    inverse=copy.deepcopy(after);inverse['module']=before['module']
    inverse['functions']=[prior[f['name']] if f['name'] in changed else f for f in after['functions']]
    assert api[4](inverse).encode()==raw
    proof.update(schema='hepta.runtime.public-inode.frontend-author.v2',aliases=names,baseline=support.identity(raw),
        changed_functions=sorted(changed),whole_original_source_reproduced=True,whole_original_source_inverse=True,
        edits=edits,public_selector=22,global_gateway_slot=73,owned_ssh_slot=74,public_route_qualified=False)
    a.output.mkdir(parents=True,exist_ok=False)
    for n,b in {'public_inode_frontend.hepta':result,'public_inode_frontend_composition.json':support.ENCODE(proof),
        'public_inode_frontend.pseudo':current.encode(),'author.py':Path(__file__).read_bytes()}.items():(a.output/n).write_bytes(b)
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')},sort_keys=True))
if __name__=='__main__':main()
