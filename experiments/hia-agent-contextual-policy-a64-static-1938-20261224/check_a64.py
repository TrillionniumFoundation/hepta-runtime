"""Same pure-scalar HIA source: stock Direct A64 static object and independent ELF checks."""
from pathlib import Path
import json,sys,struct,hashlib
core,d=map(Path,sys.argv[1:3]);sys.path.insert(0,str(core.resolve()))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_aarch64_direct import emit_program_aarch64_direct
from hepta.hia_program_native import emit_program_machine
from hepta.hia_program_runtime import execute_program
p=assemble_program((d/'profile_policy.hepta').read_bytes())
raw=emit_program_aarch64_direct(p).object_bytes;assert raw==(d/'policy-a64.o').read_bytes()
x86=emit_program_machine(p).object_bytes;assert x86==(d/'policy.o').read_bytes()
sha=lambda b:hashlib.sha256(b).hexdigest()
assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',raw,16)==(1,183)
shoff=struct.unpack_from('<Q',raw,40)[0];ent,num,sti=struct.unpack_from('<HHH',raw,58);assert ent==64 and shoff+ent*num<=len(raw) and 0<sti<num
sections=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+i*ent) for i in range(num)]
def data(i):
 x=sections[i];assert x[4]+x[5]<=len(raw);return raw[x[4]:x[4]+x[5]]
def string(tab,offset):
 assert 0<=offset<len(tab);e=tab.index(0,offset);return tab[offset:e].decode('ascii')
names=[string(data(sti),x[0]) for x in sections];assert len(set(names))==len(names)
ti=names.index('.text');si=names.index('.symtab');ri=names.index('.rela.text')
assert sections[ti][2]&4 and not sections[ti][2]&1
assert sections[ri][1]==4 and sections[ri][6]==si and sections[ri][7]==ti and sections[ri][9]==24
syms=[];symraw=data(si);strs=data(sections[si][6]);assert sections[si][9]==24 and len(symraw)%24==0
for i in range(0,len(symraw),24):
 nm,info,other,shndx,value,size=struct.unpack_from('<IBBHQQ',symraw,i);syms.append({'name':string(strs,nm),'section':shndx,'value':value,'size':size,'type':info&15})
text=data(ti);rels=[]
for i in range(0,len(data(ri)),24):
 off,info,add=struct.unpack_from('<QQq',data(ri),i);index=info>>32;assert info&0xffffffff==283 and 0<=index<len(syms) and off%4==0 and off+4<=len(text)
 word=struct.unpack_from('<I',text,off)[0];assert word==0x94000000 and add==0
 target=syms[index];local=target['section']==ti
 rel={'offset':off,'type':'R_AARCH64_CALL26','symbol':target['name'],'symbol_section':target['section'],'instruction_hex':f'{word:08x}','defined_in_text':local}
 if local:
  delta=target['value']-off;assert delta%4==0 and -(1<<27)<=delta<(1<<27);rel['static_displacement_if_linked_same_text']=delta
 else:assert target['section']==0 and target['name']=='abort'
 rels.append(rel)
assert sum(r['symbol']=='abort' for r in rels)==2 and sum(r['symbol']=='__hia_aarch64_fn_0' for r in rels)==3 and sum(r['symbol']=='__hia_aarch64_fn_1' for r in rels)==1
assert any(s['name']=='choose_profile' and s['section']==ti for s in syms)
cases=[]
for x in json.loads((d/'PORTABLE_CONTEXT_INPUTS.json').read_text()):
 r=execute_program(p,'choose_profile',x['args_u64']);assert r['status']=='returned' and r['result']==x['expected_index']
 cases.append({'profile':x['profile'],'context':x['context'],'value':r['result']})
out={'schema':'hepta.audit.same-context-policy-direct-aarch64-static.v1','core_sha256':p.sha256,'x64_object_sha256':sha(x86),'aarch64_object_sha256':sha(raw),'aarch64_object_bytes':len(raw),'aarch64_text_bytes':len(text),'aarch64_relocations':rels,'actual_stock_vm_cases':cases,'aarch64_linked_or_executed':False,'external_abort_relocations_retained':True,'whole_machine_refinement_proved':False,'scope':'same standalone pure scalar source, stock Direct static ET_REL only and source VM; actual typed module target and runtime/physical A64 not qualified'}
(d/'ACTUAL_A64_STATIC.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(out)
