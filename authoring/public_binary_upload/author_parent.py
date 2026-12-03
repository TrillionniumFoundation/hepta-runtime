#!/usr/bin/env python3
"""Derive the upload parent from the complete qualified public parent owner."""
from pathlib import Path
import argparse,ast,copy,json,sys
sys.dont_write_bytecode=True

def main():
 p=argparse.ArgumentParser()
 for key in ('runtime','hepta','output'):p.add_argument('--'+key,type=Path,required=True)
 a=p.parse_args();root=a.runtime.resolve(strict=True);out=a.output.absolute()
 assert not out.exists()
 sys.path.insert(0,str(root/'authoring/public_publication_v1'))
 import source_support as support
 api=support.tools(a.hepta.resolve(strict=True))
 original=(root/'native/public_binary_parent_owner.hepta').read_bytes()
 composition=json.loads((root/'native/public_binary_parent_owner_composition.json').read_bytes())
 before=api[3](original).as_dict();aliases=composition['aliases']
 pseudo=(root/'runtime_support/binary_write/source/parent/native/binary_parent_owner.pseudo').read_text()
 source={n.name:ast.get_source_segment(pseudo,n)+'\n' for n in ast.parse(pseudo).body if isinstance(n,ast.FunctionDef)}
 request=int.from_bytes(b'HBUPQ001','little');response=int.from_bytes(b'HBUPR001','little');work=int.from_bytes(b'HBUPW001','little')
 body_request=int.from_bytes(b'HBUBQ001','little');body_response=int.from_bytes(b'HBUBR001','little');receipt=int.from_bytes(b'HBURR001','little')
 edits=[]
 def edit(name,old,new,count=1):
  assert source[name].count(old)==count,(name,old,source[name].count(old))
  source[name]=source[name].replace(old,new);edits.append({'function':name,'before':old,'after':new,'count':count})
 edit('entry','if load(s,0)!=3544386032655942216 or load(s,88)!=length(s)-96:',f'if load(s,0)!={request}:')
 edit('entry','    if command==1:\n        if valid_start(s)==0:','    if command==1:\n        if length(s)<176 or load(s,88)!=length(s)-176:\n            return 4294967295\n        if valid_start(s)==0:')
 edit('entry','required(load(s,32),load(s,40),load(s,48),load(s,56))','required(load(s,32),load(s,40),load(s,48),64+load(s,56)+load(s,72)+load(s,80))')
 edit('entry','3544386058425745992',str(work),3)
 edit('entry','put(w,96,load(s,56))','put(w,96,64+load(s,56)+load(s,72)+load(s,80))')
 edit('entry','copy_in(s,w,96+get(w,72)+get(w,80),get(w,120),get(w,88))','copy_in(s,w,176+get(w,72)+get(w,80),get(w,120),get(w,88))')
 edit('entry','        copy_in(s,w,96+get(w,72)+get(w,80)+get(w,88),get(w,128),get(w,96))','''        put(w,get(w,128),load(s,24))
        put(w,get(w,128)+8,load(s,56))
        put(w,get(w,128)+16,load(s,72))
        put(w,get(w,128)+24,load(s,80))
        put(w,get(w,128)+32,load(s,96))
        put(w,get(w,128)+40,load(s,104))
        put(w,get(w,128)+48,load(s,112))
        put(w,get(w,128)+56,0)
        copy_in(s,w,176+get(w,72)+get(w,80)+get(w,88),get(w,128)+64,get(w,96)-64)''')
 edit('entry','normalize(s,w,96,get(w,72),get(w,104),224)','normalize(s,w,176,get(w,72),get(w,104),224)')
 edit('entry','normalize(s,w,96+get(w,72),get(w,80),get(w,112),240)','normalize(s,w,176+get(w,72),get(w,80),get(w,112),240)')
 edit('entry','    else:\n        if length(w)<4096','    else:\n        if load(s,88)!=length(s)-96:\n            return 4294967295\n        if length(w)<4096')
 source['valid_start']='''def valid_start(s:readbuf) -> u64:
    if load(s,16)!=0 or load(s,24)<1 or load(s,24)>3 or load(s,64)>1:
        return 0
    if load(s,112)>15:
        return 0
    at=120
    while at<176:
        if load(s,at)!=0:
            return 0
        at=at+8
    left=length(s)-176
    at=32
    while at<=56:
        amount=load(s,at)
        if amount>left:
            return 0
        left=left-amount
        at=at+8
    identity=load(s,72)
    digest=load(s,80)
    if identity>left or digest!=left-identity:
        return 0
    if load(s,64)==0 and load(s,48)!=0:
        return 0
    mask=load(s,112)
    if (mask&1)==0 and load(s,96)!=0:
        return 0
    if (mask&2)==0 and load(s,104)!=0:
        return 0
    if (mask&4)==0 and load(s,56)!=0:
        return 0
    if (mask&8)==0 and digest!=0:
        return 0
    position=176
    at=32
    while at<=80:
        if at!=64:
            amount=load(s,at)
            if utf8(s,position,amount)==0:
                return 0
            position=position+amount
        at=at+8
    return 1
'''
 source['body_start']=f'''def body_start(w:mutbuf) -> u64:
    source=get(w,128)
    size=get(w,216)+get(w,88)+get(w,96)-64
    start=get(w,136)
    fill_range(w,start,160,0)
    put(w,start,{body_request})
    put(w,start+8,1)
    put(w,start+24,get(w,source))
    put(w,start+40,get(w,216))
    put(w,start+48,get(w,88))
    put(w,start+56,get(w,source+8))
    put(w,start+64,get(w,184))
    put(w,start+72,get(w,source+16))
    put(w,start+80,get(w,source+24))
    put(w,start+88,size)
    put(w,start+96,get(w,source+32))
    put(w,start+104,get(w,source+40))
    put(w,start+112,get(w,source+48))
    copy_within(w,start+160,get(w,112)+get(w,208),get(w,216))
    copy_within(w,start+160+get(w,216),get(w,120),get(w,88))
    copy_within(w,start+160+get(w,216)+get(w,88),source+64,get(w,96)-64)
    return size+160
'''
 for name in ('short','request','finish'):edit(name,'3544386036950909512',str(response))
 edit('flow','3544386036901036616',str(body_response))
 edit('flow','''            if tag!=3544386040927240776 and tag!=3544386036883017032 and tag!=3544386036649119560:
                return 4294967295
            if get(w,get(w,152)+72)!=3 or get(w,get(w,152)+120)!=get(w,48)-128:
                return 4294967295''',f'''            if get(w,get(w,152)+120)!=get(w,48)-128:
                return 4294967295
            if tag=={receipt}:
                if get(w,get(w,152)+72)!=1 or get(w,get(w,152)+80)!=0 or get(w,get(w,152)+88)!=1:
                    return 4294967295
                if get(w,get(w,152)+96)!=0 or get(w,get(w,152)+104)!=0 or get(w,get(w,152)+112)!=0:
                    return 4294967295
            else:
                if tag!=3544386040927240776 and tag!=3544386036883017032 and tag!=3544386036649119560:
                    return 4294967295
                if get(w,get(w,152)+72)!=3:
                    return 4294967295''')
 changed=['entry','valid_start','body_start','short','request','flow','finish']
 delta='\n'.join(source[n] for n in changed)
 raw,names,proof=support.compile_delta(api,original,aliases,delta,{},'binary_upload_parent_owner')
 after=api[3](raw).as_dict();old={f['name']:f for f in before['functions']}
 expected={aliases[n] for n in changed};actual={f['name'] for f in after['functions'] if f!=old.get(f['name'])}
 assert actual==expected,(actual,expected)
 inverse=copy.deepcopy(after);inverse['module']=before['module']
 inverse['functions']=[old[f['name']] if f['name'] in expected else f for f in inverse['functions']]
 assert api[4](inverse).encode()==original
 proof.update(schema='hepta.runtime.binary-upload-parent.author.v1',aliases=names,baseline=support.identity(original),explicit_edits=edits,changed_functions=changed,whole_original_inverse=True,retained_functions=len(old)-len(expected),request='HBUPQ001',response='HBUPR001',body_request='HBUBQ001',body_response='HBUBR001',native_executed=False,original_compared=False,public_route=False)
 out.mkdir(parents=True)
 (out/'binary_upload_parent_owner.hepta').write_bytes(raw)
 (out/'binary_upload_parent_owner_composition.json').write_bytes(support.ENCODE(proof))
 (out/'delta.pseudo').write_text(delta)
 print(json.dumps({'source':support.identity(raw),'functions':len(after['functions']),'retained_functions':proof['retained_functions'],'changed_functions':changed},sort_keys=True))

if __name__=='__main__':main()
