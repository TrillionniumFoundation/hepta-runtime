from pathlib import Path
from fractions import Fraction
import ctypes,hashlib,json,math,os,random,struct,sys,re
import z3
CORE,PARSER,SIZER,CLASSIFIER,INTEGER_DECODER,INTEGER_SIZER,REF,OUT=map(Path,sys.argv[1:9]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_json_decode_native import arena_sizes,materialize
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
assert sha(PARSER)=='8e4140a2aae8dcd1ac66831c69c78544795fe312c556427e905a61909528da5c'
assert sha(SIZER)=='a73bf968a9edc6bd5999a403588e24df4935cefc39718b5b2966a0d975a1547f'
assert sha(REF)=='e47166e5db6a1c2576a30ffafb3fca776f2f8cbd10898dd8055a1d189680543c'
def load(path,name,args,ret):
 raw=path.read_bytes();fd,_=_sealed_executable(raw);assert os.pread(fd,len(raw)+1,0)==raw
 lib=ctypes.CDLL('/proc/self/fd/'+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);fn=getattr(lib,name);fn.argtypes=args;fn.restype=ret;verify_loaded_symbols(fd,{name:fn});return fd,lib,fn
df,dl,D=load(PARSER,'f0',[ctypes.c_void_p,ctypes.c_uint64]*3,ctypes.c_uint64)
sf,sl,S=load(SIZER,'json_finite_length',[ctypes.c_uint64],ctypes.c_uint32)
cf,cl,C=load(CLASSIFIER,'json_number_kind',[ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint32)
assert sha(INTEGER_DECODER)=='cdc327248b809b709ef4be709f42ef9feeefef6ae59255620b136932543aa276'
assert sha(INTEGER_SIZER)=='43ee906760de619be95c1b960e4997c623913503c51b4c5c00cb329c8b73c2ea'
idf,idl,ID=load(INTEGER_DECODER,'f0',[ctypes.c_void_p,ctypes.c_uint64]*3,ctypes.c_uint64)
isf,isl,IS=load(INTEGER_SIZER,'json_arena_size',[ctypes.c_void_p,ctypes.c_uint64]*2,ctypes.c_uint64)
rf,rl,R=load(REF,'number_reference',[ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_uint64)],ctypes.c_uint32)
rng=random.Random(20261248)
wires=[b'0',b'-0',b'0.0',b'-0.0',b'1e-5',b'1e-6',b'1e-9',b'1e308',b'1e309',b'1e-324',b'5e-324',b'-1e-99999',b'1e99999',b'18446744073709551615',b'18446744073709551616',b'-9223372036854775808',b'-9223372036854775809']
wires += [str(rng.randrange(-(1<<80),1<<80)).encode() for _ in range(3000)]
wires += [str(rng.randrange(-(1<<63),(1<<64))).encode() for _ in range(4000)]
for center in (-(1<<63),0,1<<63,1<<64):
 wires += [str(x).encode() for x in range(center-100,center+101)]
for _ in range(10000):
 b=rng.getrandbits(64);v=struct.unpack('<d',struct.pack('<Q',b))[0]
 if math.isfinite(v):wires.append(repr(v).encode())
for _ in range(2000):
 n=rng.randrange(1,100);digits=str(rng.randrange(1,10))+''.join(str(rng.randrange(10)) for _ in range(n-1))
 if rng.randrange(2):digits+='.'+''.join(str(rng.randrange(10)) for _ in range(rng.randrange(1,100)))
 digits+=rng.choice(['e','E'])+rng.choice(['','+','-'])+str(rng.randrange(400))
 wires.append((('-' if rng.randrange(2) else '')+digits).encode())
# Exact rational midpoints, with both signs and a perturbation beyond
# the original converter's 800 retained significant digits.
midpoints={}
for lower in (0,1,2,(1<<52)-1,1<<52,(1<<52)+1,0x3fefffffffffffff,0x3ff0000000000000,0x3ff0000000000001,0x7feffffffffffffe,0x7fefffffffffffff):
 lo=Fraction.from_float(struct.unpack('<d',struct.pack('<Q',lower))[0]);hi=Fraction(1<<1024) if lower==0x7fefffffffffffff else Fraction.from_float(struct.unpack('<d',struct.pack('<Q',lower+1))[0])
 m=(lo+hi)/2;scale=10**1600;assert m.numerator*scale%m.denominator==0;co=m.numerator*scale//m.denominator
 for adjust in (-1,0,1):
  d=str(co+adjust).rjust(1601,'0');text=d[:-1600]+'.'+d[-1600:];e=lower if adjust<0 else lower+1 if adjust>0 else lower+(lower&1)
  for neg in (False,True):
   wire=(('-' if neg else '')+text).encode();midpoints[wire]=e|((1<<63) if neg else 0);wires.append(wire)
invalid=[b'01',b'1e+',b'1.',b'NaN',b'Infinity',b'+1',b'--1',b'.5',b'0x10',b'1..0',b'1e',b'1e-']
wires+=invalid
counts={'parser_calls':0,'rust_number_calls':0,'accepted_both':0,'both_refused':0,'actual_native_finite_sizer_calls':0,'integer_value_classifications':0,'actual_native_integer_decoder_calls':0,'actual_original_integer_materializations':0,'actual_native_integer_sizer_calls':0,'exact_midpoint_checks':0,'native_lexical_classifier_calls':0,'native_lexical_refusals':0,'native_lexically_valid_nonfinite':0}
mismatches=[];rust_midpoint_mismatches=[]
for wire in wires:
 inp=ctypes.create_string_buffer(wire);before=inp.raw;out=ctypes.create_string_buffer(b'\xa5'*8,8);work=ctypes.create_string_buffer(b'\x93'*4096,4096);ref=(ctypes.c_uint64*2)()
 status=D(inp,len(wire),out,8,work,4096);counts['parser_calls']+=1
 kind=R(inp,len(wire),ref);counts['rust_number_calls']+=1
 ck=C(inp,len(wire));counts['native_lexical_classifier_calls']+=1
 lexical=re.fullmatch(rb'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?',wire) is not None
 if kind in (0,1,2):assert ck==kind,(wire[:80],ck,kind)
 elif lexical:assert ck==2,(wire[:80],ck);counts['native_lexically_valid_nonfinite']+=1
 else:assert ck==0xffffffff,(wire[:80],ck);counts['native_lexical_refusals']+=1
 assert inp.raw==before and status in (8,0xffffffff,0xfffffffc)
 if status!=8:assert out.raw==b'\xa5'*8
 nativebits=struct.unpack('<Q',out.raw)[0] if status==8 else None
 if wire in midpoints:
  exp=midpoints[wire];counts['exact_midpoint_checks']+=1
  if (exp>>52)&2047==2047:assert status==0xfffffffc
  else:assert status==8 and nativebits==exp,(wire[:40],nativebits,exp)
  if (kind in (0,1,2))!=(status==8) or (status==8 and ref[0]!=exp):
   rust_midpoint_mismatches.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'expected_bits':exp,'rust_kind':kind,'rust_bits':ref[0]})
 if status==8 and kind in (0,1,2):
  counts['accepted_both']+=1
  if nativebits!=ref[0]:mismatches.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'preview':wire[:80].decode(),'native_bits':nativebits,'rust_bits':ref[0],'kind':kind})
  if ck==2:
   length=S(nativebits);counts['actual_native_finite_sizer_calls']+=1
   if length!=ref[1]:mismatches.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'preview':wire[:80].decode(),'native_size':length,'rust_size':ref[1],'kind':kind})
  else:
   counts['integer_value_classifications']+=1
   cap,ws=arena_sizes(len(wire),4096,32);arena=ctypes.create_string_buffer(cap);space=ctypes.create_string_buffer(ws);struct.pack_into('<QQ',space,48,4096,32)
   used=ID(inp,len(wire),arena,cap,space,ws);counts['actual_native_integer_decoder_calls']+=1
   assert 64<=used<=cap;exact=arena.raw[:used];materialize(exact,wire);counts['actual_original_integer_materializations']+=1
   length=IS(arena,used,inp,len(wire));counts['actual_native_integer_sizer_calls']+=1
   assert length==ref[1] and arena.raw[:used]==exact and inp.raw==before
 elif status!=8 and kind not in (0,1,2):counts['both_refused']+=1
 else:mismatches.append({'wire_sha256':hashlib.sha256(wire).hexdigest(),'preview':wire[:80].decode(),'native_status':status,'rust_kind':kind})
# Independent exhaustive short byte lexemes and seeded larger random byte strings.
# Classifier performs lexical validation only; finite range remains original parser.
extra=[bytes([i]) for i in range(256)]+[bytes([a,b]) for a in range(256) for b in range(256)]
extra += [bytes(rng.getrandbits(8) for _ in range(rng.randrange(3,13))) for _ in range(10000)]
lex_count=lex_refuse=0
for wire in extra:
 inp=ctypes.create_string_buffer(wire);before=inp.raw
 actual=C(inp,len(wire));lexical=re.fullmatch(rb'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?',wire) is not None
 assert (actual!=0xffffffff)==lexical and inp.raw==before
 lex_count+=1;lex_refuse+=not lexical
counts['additional_native_classifier_lexical_differential']=lex_count
counts['additional_native_classifier_lexical_refusals']=lex_refuse
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine
source=CLASSIFIER.with_suffix('.hepta');p=assemble_program(source.read_bytes())
im=emit_program_machine(p,foreign_buffer_exports=(('json_number_kind',1<<20),));assert hashlib.sha256(im.object_bytes).hexdigest()==sha(CLASSIFIER.with_suffix('.o'))
bs={b['id']:b for b in p.as_dict()['functions'][0]['blocks']}
assert bs['add_digit']['term']['then']['target']=='overflow_digit' and bs['add_digit']['term']['else']['target']=='in_range_digit'
assert bs['overflow_digit']['term']['target']==bs['in_range_digit']['term']['target']=='digits'
a,d=z3.Ints('acc digit');proof=[]
for limit in (1<<63,(1<<64)-1):
 q,r=divmod(limit,10);ok=z3.Or(a<q,z3.And(a==q,d<=r));pre=z3.And(a>=0,a<=limit,d>=0,d<=9)
 for name,bad in [('exact_digit_range',ok!=(a*10+d<=limit)),('no_next_wrap',z3.And(ok,a*10+d>=1<<64))]:
  solver=z3.Solver();solver.add(pre,bad);assert solver.check()==z3.unsat
  proof.append({'name':name,'limit':limit,'result':'unsat','smt_sha256':hashlib.sha256(solver.to_smt2().encode()).hexdigest()})
verify_loaded_symbols(idf,{'f0':ID});verify_loaded_symbols(isf,{'json_arena_size':IS});verify_loaded_symbols(cf,{'json_number_kind':C});verify_loaded_symbols(df,{'f0':D});verify_loaded_symbols(sf,{'json_finite_length':S});verify_loaded_symbols(rf,{'number_reference':R})
report={'schema':'hepta.runtime.audit.raw-number-lexeme-decimal-and-size.v1','parser_linked_sha256':sha(PARSER),'finite_sizer_linked_sha256':sha(SIZER),'rust_ref_sha256':sha(REF),'classifier_source_sha256':sha(source),'classifier_core_sha256':p.sha256,'classifier_object_sha256':sha(CLASSIFIER.with_suffix('.o')),'classifier_linked_sha256':sha(CLASSIFIER),'classifier_proof':proof,'integer_decoder_linked_sha256':sha(INTEGER_DECODER),'integer_sizer_linked_sha256':sha(INTEGER_SIZER),'counts':counts,'mismatches':mismatches,'exact_midpoint_Rust_mismatches':rust_midpoint_mismatches,'scope':'actual unchanged stock HIA decimal parser and actual separately emitted HIA finite size helper, host harness joins bits or original validated integer arena, according to separately executed native kind; original Rust number classification and writer observed. Original raw JSON decoder and integer/float classification remain untouched. No installed route or whole JSON decoder.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({'counts':counts,'mismatches':len(mismatches),'midpoint_rust_mismatches':len(rust_midpoint_mismatches),'first':mismatches[:5]},sort_keys=True))
