#!/usr/bin/env python3
"""Explicit 3.14 FileIO/BufferedWriter lock delta over the actual upload body."""
import argparse,ast,copy,json,re,sys
from pathlib import Path
sys.dont_write_bytecode=True

def main():
    p=argparse.ArgumentParser()
    for key in ('runtime','hepta','source','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();sys.path.insert(0,str(a.runtime.resolve()/'authoring/public_publication_v1'))
    import source_support as support
    api=support.tools(a.hepta.resolve(strict=True));original=(a.source/'binary_upload_body.hepta').read_bytes()
    assert support.identity(original)=={'bytes':346149,'sha256':'b60b3e204f9c15dde6a2fde06f5b7e9996037bb7a9743b38e0a0e4337010b7d7'}
    comp=json.loads((a.source/'binary_upload_body_composition.json').read_bytes());pseudo=(a.source/'generated_body.pseudo').read_text()
    funcs={n.name:ast.get_source_segment(pseudo,n)+'\n' for n in ast.parse(pseudo).body if isinstance(n,ast.FunctionDef)};edits=[]
    def edit(name,before,after,count=1):
        assert funcs[name].count(before)==count,(name,before,funcs[name].count(before))
        funcs[name]=funcs[name].replace(before,after);edits.append(dict(function=name,before=before,after=after,count=count))
    edit('lock_flow','''    if phase==20:
        return write_request(w,o,21,1,2,get(w,112),0,0,0,0)''','''    if phase==20:
        put(w,496,1)
        put(w,504,131072)
        return write_request(w,o,21,1,2,get(w,112),0,0,0,0)''')
    edit('lock_flow','''                put(w,8,32)
                return NEXT
        put(w,8,22)''','''                put(w,8,32)
                return NEXT
            if (u32_at(w,WRITE_REPLY+24)&61440)!=8192:
                put(w,496,0)
            block=get(w,WRITE_REPLY+56)
            if negative(block)==0 and block>131072:
                if block>8388608:
                    block=8388608
                put(w,504,block)
        put(w,8,22)''')
    edit('lock_flow','''    if phase==24:
        return write_request(w,o,25,1,9,get(w,112),0,0,0,0)''','''    if phase==24:
        if (get(w,496)&1)==0:
            put(w,8,26)
            return NEXT
        return write_request(w,o,25,1,9,get(w,112),0,0,0,0)''')
    edit('lock_flow','''    if phase==26:
        return write_request(w,o,27,1,8,get(w,112),1,0,0,0)''','''    if phase==26:
        return write_request(w,o,34,1,16,get(w,112),get(w,504),0,0,0)
    if phase==34:
        if get(w,48)!=0:
            return INVALID
        if negative(result)!=0:
            return lock_memory_error(w)
        if result!=0:
            return INVALID
        put(w,496,2)
        put(w,8,35)
        return NEXT
    if phase==35:
        return write_request(w,o,27,1,8,get(w,112),1,0,0,0)''')
    edit('write_finish','''        if get(w,112)!=MAXIMUM:
            return write_request(w,o,93,1,3,get(w,112),0,0,0,0)
        put(w,8,99)''','''        if get(w,112)!=MAXIMUM:
            return write_request(w,o,93,1,3,get(w,112),0,0,0,0)
        if (get(w,496)&2)!=0:
            return write_request(w,o,94,1,17,0,0,0,0,0)
        put(w,8,99)''')
    edit('write_finish','''    if phase==99:
        kind=0''','''    if phase==94:
        if result!=0 or get(w,48)!=0:
            return INVALID
        put(w,496,0)
        put(w,8,90)
        return NEXT
    if phase==99:
        kind=0''')
    for offset,value in [(104,9997),(112,9997),(120,9998)]:
        edit('receipt_packet',f'put(w,at+{offset},{value})',f'put(w,at+{offset},20000)')
    edit('fingerprint_done','''def fingerprint_done(w:mutbuf) -> u64:
    if complete_child(w,RESPONSE)==0:''','''def fingerprint_done(w:mutbuf) -> u64:
    if get(w,48)>=64 and get(w,40)==get(w,48):
        if get(w,WRITE_REPLY)==RECEIPT_RESPONSE:
            return child_error(w,WRITE_REPLY,get(w,48))
    if complete_child(w,RESPONSE)==0:''')
    memory='''def lock_memory_error(w:mutbuf) -> u64:
    fill_range(w,ERROR,77,0)
    put(w,ERROR,RECEIPT_RESPONSE)
    put(w,ERROR+8,1)
    put(w,ERROR+24,1)
    put(w,ERROR+56,13)
'''
    for i,b in enumerate(b'MemoryError: '):memory+=f'    store(w,ERROR+{64+i},{b})\n'
    memory+='    put(w,176,77)\n    put(w,8,90)\n    return NEXT\n'
    changed=['lock_flow','write_finish','receipt_packet','fingerprint_done'];delta='\n'.join(funcs[n] for n in changed)+'\n'+memory
    constants=comp['constants'];expanded=re.sub(r'\b('+ '|'.join(map(re.escape,constants))+r')\b',lambda m:str(constants[m[0]]),delta)
    raw,aliases,proof=support.compile_delta(api,original,comp['aliases'],expanded,{},'binary_upload_body_314')
    before=api[3](original).as_dict();after=api[3](raw).as_dict();old={f['name']:f for f in before['functions']};changed_names={comp['aliases'][n] for n in changed}
    actual={f['name'] for f in after['functions'] if f['name'] in old and f!=old[f['name']]};assert actual==changed_names
    inverse=copy.deepcopy(after);inverse['module']=before['module'];inverse['functions']=[old[f['name']] if f['name'] in changed_names else f for f in after['functions'] if f['name'] in old]
    assert api[4](inverse).encode()==original
    proof.update(schema='hepta.runtime.binary-upload-body-314.author.v1',baseline=support.identity(original),aliases=aliases,constants=constants,
        explicit_edits=edits,changed_functions=changed,new_functions=['lock_memory_error'],whole_original_inverse=True,
        original_profile='CPython 3.14.4',parse_budget=20000,encode_budget=20000,compare_budget=20000,
        lock_effects={'16':'reserve actual lock buffer after FileIO initialization','17':'release actual lock buffer after raw close'},
        normal_lock_seek_order=['END','CUR','CUR'],buffer_min=131072,buffer_max=8388608,executed=False,public_route=False)
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'binary_upload_body.hepta').write_bytes(raw)
    (a.output/'binary_upload_body_composition.json').write_bytes(support.ENCODE(proof));(a.output/'delta.pseudo').write_text(delta)
    (a.output/'author.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')}))

if __name__=='__main__':main()
