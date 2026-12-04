#!/usr/bin/env python3
"""Author the inode public continuation while retaining the original write graph."""
import argparse, ast, copy, json, sys
from pathlib import Path
sys.dont_write_bytecode=True

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args();root=a.runtime.resolve(strict=True)
    sys.path.insert(0,str(root/'authoring/public_publication_v1'))
    import source_support as support
    sys.path.insert(0,str(root/'authoring/public_binary_write'))
    from author_gateway import WriteReadProjection
    api=support.tools(a.hepta.resolve(strict=True))
    raw=(root/'native/public_binary_write_gateway.hepta').read_bytes()
    composition=json.loads((root/'native/public_binary_write_gateway_composition.json').read_bytes())
    renamed,magic_changes=support.renamed(api,raw,{'HBWWQ002':'HBIWQ002','HBWWQ003':'HBIWQ003'},'runtime_public_inode_gateway')
    original=(root/'authoring/public_binary_write/gateway_write.pseudo').read_text()
    old_current=original[original.index('def after_current('):original.index('\ndef after_config(')]
    new_current='''def after_current(s:readbuf,o:mutbuf,w:mutbuf,code:u64,size:u64) -> u32:
    at=region(w,1)
    if code!=size or size<64 or get(w,at)!=PLAN_RESULT or get(w,at+16)!=5 or get(w,at+56)!=size-64:
        return INVALID
    if get(w,at+8)==1:
        return finish(o,w,1,at+64,size-64)
    if get(w,416)==0:
        if get(w,at+8)!=2 or get(w,at+24)!=2 or get(w,at+32)!=9 or get(w,at+40)!=1 or get(w,at+48)!=0:
            return INVALID
        if reserve(w,3,size-64)==0:
            return pending_grow(o,w)
        copy_range(w,w,region(w,3),region(w,1)+64,size-64)
        put(w,200,size-64)
        put(w,416,1)
        return prepare(s,o,w,3)
    if get(w,416)!=1 or get(w,at+8)!=3 or get(w,at+32)!=7 or get(w,at+40)!=1 or get(w,at+48)!=0:
        return INVALID
    if reserve(w,5,size-64)==0:
        return pending_grow(o,w)
    copy_range(w,w,region(w,5),region(w,1)+64,size-64)
    put(w,208,size-64)
    return prepare(s,o,w,5)
'''
    edits=[
      (old_current.replace('get(w,at+16)!=3','get(w,at+16)!=5'),new_current,1),
      ('get(w,at+16)!=3','get(w,at+16)!=5',3),
      ('    put(w,408,0)\n','    put(w,408,0)\n    put(w,416,0)\n',1),
      ('get(w,at+24)!=2 or get(w,at+32)!=9 or get(w,at+40)!=1','get(w,at+24)!=1 or get(w,at+32)!=8 or get(w,at+40)!=0',1),
      ('    put(w,at+16,3)\n','    put(w,at+16,5)\n',1),
      ('return child(w,12,size+24,phase)','return child(w,14,size+24,phase)',1),
      ('root>MAXIMUM-69 or host>MAXIMUM-69-root or path>MAXIMUM-69-root-host','root>MAXIMUM-75 or host>MAXIMUM-75-root or path>MAXIMUM-75-root-host',1),
      ('size=69+root+host+path','size=75+root+host+path',1),
      ('put(w,at+40,5)','put(w,at+40,11)',1),
      ('        store(w,end,119)\n        store(w,end+1,114)\n        store(w,end+2,105)\n        store(w,end+3,116)\n        store(w,end+4,101)\n',
       ''.join('        store(w,end'+('+'+str(i) if i else '')+','+str(c)+')\n' for i,c in enumerate(b'inode_patch')),1),
    ]
    modified=original
    # The new branch contains an identical root test; edit the retained fence
    # before installing the new branch so the later root lookup stays phase 2.
    edits=[*edits[1:],edits[0]]
    for before,after,count in edits:
        support.require(modified.count(before)==count,'inode gateway original anchor differs: '+before)
        modified=modified.replace(before,after)
    inverse=modified
    for before,after,count in reversed(edits):
        support.require(inverse.count(after)==count,'inode gateway inverse anchor differs: '+after)
        inverse=inverse.replace(after,before)
    support.require(inverse==original,'whole write pseudo inverse differs')
    changed={'after_params','after_fence','after_current','prepare_typed_write','prepare_write_access'}
    selected=[f for f in ast.parse(modified).body if f.name in changed]
    support.require(len(selected)==5,'inode policy function count differs')
    read_original=(root/'authoring/public_read/gateway.pseudo').read_text()
    prep=next(f for f in ast.parse(read_original).body if f.name=='prepare')
    projected=WriteReadProjection().visit(copy.deepcopy(prep));count=0
    for node in projected.body:
        if not isinstance(node,ast.If):continue
        if ast.dump(node.test)==ast.dump(ast.parse('phase == 1',mode='eval').body):
            node.body=ast.parse('return prepare_typed_write(s,o,w,phase)').body;count+=1
        if ast.dump(node.test)==ast.dump(ast.parse('phase == 5',mode='eval').body):
            node.body=ast.parse('return prepare_write_access(s,o,w,phase)').body;count+=1
    support.require(count==2,'original prepare phases differ')
    old_prep=ast.unparse(ast.fix_missing_locations(projected))
    prep_edits=[('put(w, at + 8, choose(phase == 4, 2, 0))','put(w, at + 8, choose(phase == 4, 1 + get(w, 416), 0))'),
                ('put(w, at + 8, 4)','put(w, at + 8, 6)')]
    new_prep=old_prep
    for before,after in prep_edits:
        support.require(new_prep.count(before)==1,'prepare anchor differs: '+before)
        new_prep=new_prep.replace(before,after)
    reverse=new_prep
    for before,after in reversed(prep_edits):
        support.require(reverse.count(after)==1,'prepare inverse differs')
        reverse=reverse.replace(after,before)
    support.require(reverse==old_prep,'whole prepare inverse differs')
    selected+=ast.parse(new_prep).body
    pseudo=ast.unparse(ast.fix_missing_locations(ast.Module(body=selected,type_ignores=[])))+'\n'
    constants={'INVALID':0xffffffff,'MAXIMUM':(1<<64)-1,
        **{name:support.WORD(value) for name,value in {
          'PARAMS_REQUEST':'HBPRQ001','PARAMS_RESULT':'HBPRR001','PLAN_REQUEST':'HBPLQ001','PLAN_RESULT':'HBPLR001',
          'MESSAGE':'HRCFGM01','CONFIG_REQUEST':'HRCFGQ01','SSH_REQUEST':'HRSSQ001','CAPTURE_RESULT':'HRSCAP01',
          'DIAGNOSTIC_REQUEST':'HSJERQ01','DIAGNOSTIC_RESULT':'HSJERR01','VALUE_RESULT':'HJSVR002',
          'TRANSPORT_REQUEST':'HRTRQ001','TRANSPORT_RESULT':'HRTRR001','AUDIT_REQUEST':'HBAUQ001'}.items()}}
    source,names,proof=support.compile_delta(api,renamed,composition['aliases'],pseudo,constants,'runtime_public_inode_gateway')
    proof.update(schema='hepta.runtime.public-inode-gateway.recovered-author.v3',aliases=names,baseline=support.identity(raw),
        private_magic_changes=magic_changes,whole_original_pseudo_inverse=True,whole_original_prepare_inverse=True,
        pseudo_edits=edits,prepare_edits=prep_edits,child_slots=[71,72,70,11,74,77,10,81,75,76,46,82,69,94,95],
        typed_kind=5,fixed_helper_kind=6,shared_lifetime_slot=73,selector_slot=97,physical_gateway_slot=96,
        ordered_operations=['typed-inode','ack','read-path-permission','apply-fields','installed-write-root','inode-plan',
                            'installed-state-root','inode-patch-audit','installed-target','owned-ssh','transport-result'],
        audit_success_required_before_ssh=True,public_route_qualified=False,deep_json_resource_semantics_qualified=False)
    out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
    (out/'public_inode_gateway.hepta').write_bytes(source)
    (out/'public_inode_gateway_composition.json').write_bytes(support.ENCODE(proof))
    (out/'public_inode_gateway.pseudo').write_text(pseudo)
    print(json.dumps(dict(source=proof['source'],functions=proof['functions'],operations=proof['operations']),sort_keys=True))
if __name__=='__main__':main()
