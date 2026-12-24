"""Verify exact emitted A64 text and all CALL26 relocations in static observer."""
from pathlib import Path
import hashlib,json,struct,sys
sha=lambda b:hashlib.sha256(b).hexdigest()
class ELF:
 def __init__(self,b,typ):
  self.b=b;assert b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(typ,183)
  shoff=struct.unpack_from('<Q',b,40)[0];ss,num,names=struct.unpack_from('<HHH',b,58)
  self.secs=[struct.unpack_from('<II4QII2Q',b,shoff+i*ss) for i in range(num)]
  st=self.data(self.secs[names]);self.by={self.string(st,s[0]):s for s in self.secs}
  sym=self.by['.symtab'];names=self.data(self.secs[sym[6]])
  self.syms=[(self.string(names,n),info,sh,val,size) for n,info,vis,sh,val,size in struct.iter_unpack('<IBBHQQ',self.data(sym))]
  self.defs={n:(val,size,sh) for n,info,sh,val,size in self.syms if sh and info&15==2 and size}
 def string(self,b,n):return b[n:b.index(b'\0',n)].decode()
 def data(self,s):return self.b[s[4]:s[4]+s[5]]
 def file_at(self,addr,n):
  for s in self.secs:
   if s[3]<=addr and addr+n<=s[3]+s[5] and s[1]!=8 and s[2]&2:return s[4]+addr-s[3]
  raise ValueError(addr)
objp,exep,out=map(Path,sys.argv[1:4]);obj=ELF(objp.read_bytes(),1);exe=ELF(exep.read_bytes(),2)
assert sha(obj.b)=='0a7ecdd29c7d6bb900e2bd3133805946786afd2065f824756aaefed25e9171f5'
text=obj.data(obj.by['.text']);assert len(text)%4==0
anchor='json_canonical_staged';symoff=obj.defs[anchor][0];base=exe.defs[anchor][0]-symoff
file_off=exe.file_at(base,len(text));linked=exe.b[file_off:file_off+len(text)]
assert all(exe.defs[n][0]-base==v and exe.defs[n][1]==size for n,(v,size,_) in obj.defs.items())
a=bytearray(linked);rels=list(struct.iter_unpack('<QQq',obj.data(obj.by['.rela.text'])));internal=external=0
for off,info,add in rels:
 assert (info&0xffffffff)==283 and add==0 and text[off:off+4]==b'\0\0\0\x94'
 n=obj.syms[info>>32][0];linked_opcode=struct.unpack_from('<I',linked,off)[0];assert linked_opcode>>26==37
 imm=linked_opcode&0x3ffffff
 if imm&(1<<25):imm-=1<<26
 actual=base+off+imm*4;assert n in exe.defs and actual==exe.defs[n][0],n
 if n in obj.defs:internal+=1
 else:assert n=='abort';external+=1
 a[off:off+4]=text[off:off+4]
assert a==text and internal+external==len(rels)
phoff=struct.unpack_from('<Q',exe.b,32)[0];ps,pn=struct.unpack_from('<HH',exe.b,54)
ph=[struct.unpack_from('<II6Q',exe.b,phoff+i*ps) for i in range(pn)]
assert not any(t==1 and flags&3==3 for t,flags,*_ in ph)
assert any(t==0x6474e551 and not flags&1 for t,flags,*_ in ph)
report={'object_sha256':sha(obj.b),'linked_executable_sha256':sha(exe.b),'exact_linked_text_sha256':sha(linked),
'text_bytes':len(text),'linked_text_file_offset':file_off,'linked_text_virtual_base':base,'tree_symbol_offset':symoff,
'all_exact_function_spans':len(obj.defs),'all_nonrelocation_text_bytes_equal':True,'relocations':len(rels),'internal_CALL26':internal,'external_abort_CALL26':external,
'no_rwx':True,'nonexec_stack':True,'scope':'static link, no target execution'}
out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
