#!/usr/bin/env python3
"""Explicitly derive the actual locked upload owner from the qualified writer."""
from pathlib import Path
import argparse,ast,copy,json,re,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser()
    for key in ('runtime','hepta','output'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();root=a.runtime.resolve(strict=True)
    sys.path.insert(0,str(root/'authoring/public_publication_v1'));import source_support as support
    api=support.tools(a.hepta.resolve(strict=True))
    base=root/'runtime_support/binary_write/source/parent/dependency/native'
    original=(base/'binary_write_body.hepta').read_bytes();comp=json.loads((base/'binary_write_body_composition.json').read_bytes())
    oldpseudo=(HERE/'retained/qualification/binary_write_body/v1/author/authoring/binary_write_body.pseudo').read_text()
    sources={n.name:ast.get_source_segment(oldpseudo,n)+'\n' for n in ast.parse(oldpseudo).body if isinstance(n,ast.FunctionDef)}
    edits=[]
    def edit(name,old,new,count=1):
        assert sources[name].count(old)==count,(name,old,sources[name].count(old))
        sources[name]=sources[name].replace(old,new);edits.append(dict(function=name,before=old,after=new,count=count))
    edit('entry','if load(s,0)!=WRITE_REQUEST or load(s,88)!=length(s)-96:','if load(s,0)!=WRITE_REQUEST:')
    edit('entry','    if command==1:\n        if valid_write_start(s)==0:','    if command==1:\n        if length(s)<160 or load(s,88)!=length(s)-160:\n            return INVALID\n        if valid_write_start(s)==0:')
    edit('entry','needed=write_required(load(s,40),load(s,48),load(s,56))','needed=upload_required(load(s,40),load(s,48),load(s,56),load(s,72),load(s,80))')
    edit('entry','        fill_range(w,0,8192,0)','        if length(o)<88+load(s,40):\n            return write_short(o,5,88+load(s,40))\n        fill_range(w,0,8192,0)')
    edit('entry','        put(w,208,PRIOR+get(w,72))','''        span=get(w,72)
        if span<128:
            span=128
        put(w,208,PRIOR+span)''')
    edit('entry','        put(w,224,DECODED+get(w,80)+64)','''        put(w,328,load(s,24))
        put(w,336,load(s,72))
        put(w,344,load(s,80))
        put(w,352,load(s,96))
        put(w,360,load(s,104))
        put(w,368,load(s,112))
        put(w,376,DECODED+get(w,80)+64)
        put(w,384,UPLOAD_ID+get(w,336))
        put(w,392,UPLOAD_SHA+get(w,344))
        put(w,224,UPLOAD_RECEIPT+1048576)''')
    edit('entry','put(w,320,get(w,64)+get(w,72)+get(w,80)+192)','put(w,320,get(w,64)+span+get(w,344)+1048576+1536)')
    edit('entry','copy_in(s,w,96,NAME,get(w,64))','copy_in(s,w,160,NAME,get(w,64))')
    edit('entry','copy_in(s,w,96+get(w,64),PRIOR,get(w,72))','copy_in(s,w,160+get(w,64),PRIOR,get(w,72))')
    edit('entry','copy_in(s,w,96+get(w,64)+get(w,72),BASE64+24,get(w,80))','''copy_in(s,w,160+get(w,64)+get(w,72),BASE64+24,get(w,80))
        copy_in(s,w,160+get(w,64)+get(w,72)+get(w,80),UPLOAD_ID,get(w,336))
        copy_in(s,w,160+get(w,64)+get(w,72)+get(w,80)+get(w,336),UPLOAD_SHA,get(w,344))''')
    edit('entry','    else:\n        if length(w)<8192','    else:\n        if load(s,88)!=length(s)-96:\n            return INVALID\n        if length(w)<8192')
    edit('regular_start','put(w,248,45)','put(w,248,78)')
    edit('write_os_error','size=45','size=78')
    edit('lock_flow','return expected_start(w,40)','put(w,8,40)\n        return NEXT')
    edit('write_finish','TEMP_NAME,46','TEMP_NAME,79')
    constants=dict(comp['constants'])
    constants.update(UPLOAD_ID='get(w,376)',UPLOAD_SHA='get(w,384)',UPLOAD_RECEIPT='get(w,392)',META_NAME=1024,FP_JSON=1152)
    for k,v in [('WRITE_REQUEST',b'HBUBQ001'),('WRITE_RESPONSE',b'HBUBR001'),('WRITE_WORK',b'HBUBW001'),
        ('RECEIPT_REQUEST',b'HBURQ001'),('RECEIPT_RESPONSE',b'HBURR001'),('JSON_RESPONSE',b'HBUJR001'),
        ('METADATA_REQUEST',b'HBUMQ001'),('METADATA_RESPONSE',b'HBUMR001'),('PY_VALUE_RESPONSE',b'HPYJSR01')]:constants[k]=int.from_bytes(v,'little')
    changed=['entry','regular_start','write_os_error','lock_flow','write_finish','write_short','write_request']
    delta='\n'.join(sources[n] for n in changed)+'\n'+(HERE/'upload_body.pseudo').read_text()
    literal={
        'upload_prefix':'.hepta-upload-','meta_suffix':'.json',
        'result_chunk_prefix':'{"upload_id":"','result_chunk_offset':'","next_offset":','result_chunk_suffix':',"visible":false}',
        'result_committed_prefix':'{"committed":true,"reused":','result_true':'true','result_false':'false',
        'result_aborted':'{"aborted":true}','result_already':'{"aborted":false,"already_committed":true}'}
    for name,text in literal.items():
        raw=text.encode();delta+=f'\ndef {name}(w:mutbuf,at:u64) -> u64:\n'
        for i,b in enumerate(raw):delta+=f'    store(w,at+{i},{b})\n'
        delta+=f'    return at+{len(raw)}\n'
    delta+='\ndef upload_literal(w:mutbuf,at:u64,code:u64) -> u64:\n'
    errors=['invalid upload ID','invalid bounded upload chunk','first chunk must start at zero',
        'replayed upload bytes differ or overlap an incomplete write','upload cannot skip bytes','invalid commit fingerprint']
    for i,text in enumerate(errors,1):
        raw=text.encode();delta+=f'    if code=={i}:\n'
        for n,b in enumerate(raw):delta+=f'        store(w,at+{n},{b})\n'
        delta+=f'        return at+{len(raw)}\n'
    delta+='    return at\n'
    expanded=re.sub(r'\b('+ '|'.join(map(re.escape,constants))+r')\b',lambda m:str(constants[m[0]]),delta)
    result,names,proof=support.compile_delta(api,original,comp['aliases'],expanded,{},'binary_upload_body')
    before=api[3](original).as_dict();after=api[3](result).as_dict();old={f['name']:f for f in before['functions']}
    generated=set(proof['generated_functions']);inverse=copy.deepcopy(after);inverse['module']=before['module']
    inverse['functions']=[old[f['name']] if f['name'] in generated else f for f in after['functions'] if f['name'] in old]
    assert api[4](inverse).encode()==original
    proof.update(schema='hepta.runtime.binary-upload-body.author.v1',aliases=names,constants=constants,
        baseline=support.identity(original),explicit_edits=edits,whole_original_inverse=True,
        input='HBUBQ001',output='HBUBR001',private_domain='typed original Rust upload fields, admitted mandatory data/size/sha presence',
        native_executed=False,original_compared=False,public_route=False)
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'binary_upload_body.hepta').write_bytes(result)
    (a.output/'binary_upload_body_composition.json').write_bytes(support.ENCODE(proof))
    (a.output/'generated_body.pseudo').write_text(delta)
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')}))

if __name__=='__main__':main()
