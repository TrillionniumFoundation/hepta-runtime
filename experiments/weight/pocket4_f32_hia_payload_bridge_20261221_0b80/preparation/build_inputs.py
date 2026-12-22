"""Generate functional inputs; never import/compile/run HIA or a model."""
import hashlib,json,math,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parent
ENTRY='wsp_f32_word_payload_v1'
def enc(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
class Builder:
 def __init__(self):self.ops=[];self.constants={}
 def op(self,opcode,typ,*args,**attrs):
  n='v'+str(len(self.ops));self.ops.append({'op':opcode,'args':list(args),'out':[{'name':n,'type':typ}],'attrs':attrs});return n
 def const(self,x,typ='u32'):
  k=(typ,x)
  if k not in self.constants:self.constants[k]=self.op('const',typ,value=x)
  return self.constants[k]
def program():
 b=Builder();mismatch=b.op('compare.ne','bool','expected','observed');mask=b.const(0x7f800000)
 oldexp=b.op('bit.and','u32','observed',mask);newexp=b.op('bit.and','u32','replacement',mask)
 oldbad=b.op('compare.eq','bool',oldexp,mask);newbad=b.op('compare.eq','bool',newexp,mask);zero=b.const(0)
 parts=[b.op('select','u32',bad,b.const(bit),zero) for bit,bad in [(1,mismatch),(2,oldbad),(4,newbad)]]
 bits=b.op('bit.or','u32',b.op('bit.or','u32',parts[0],parts[1]),parts[2]);bad=b.op('compare.ne','bool',bits,zero)
 bits64=b.op('int.cast','u64',bits,mode='wrap');error=b.op('int.add.wrap','u64',b.const(2**32,'u64'),bits64)
 replacement64=b.op('int.cast','u64','replacement',mode='wrap');result=b.op('select','u64',bad,error,replacement64)
 params=[{'name':n,'type':'u32'} for n in ('expected','observed','replacement')]
 fn={'name':ENTRY,'params':params,'returns':['u64'],'effects':[],'entry':'entry','blocks':[{'id':'entry','params':params,'ops':b.ops,'term':{'op':'ret','values':[result]}}]}
 core={'schema':'hepta.hia.program.v8','module':ENTRY,'exports':[ENTRY],'functions':[fn]};assert len(b.ops)==21
 sig=','.join(p['name']+':u32' for p in params)
 lines=['hia-asm.v1 hepta.hia.program.v8 '+ENTRY,'exports('+ENTRY+')','fn '+ENTRY+'('+sig+') -> (u64) effects() entry(entry)','block entry('+sig+')']
 for op in b.ops:
  out=op['out'][0];s='  '+out['name']+':'+out['type']+' = '+op['op']+'('+','.join(op['args'])+')'
  if op['attrs']:s+=' '+json.dumps(op['attrs'],separators=(',',':'))
  lines.append(s)
 return core,'\n'.join(lines+['  ret('+result+')','end',''])
def reference(a):
 expected,observed,replacement=a
 assert all(type(x) is int and 0<=x<2**32 for x in a)
 def finite(w):return math.isfinite(struct.unpack('<f',w.to_bytes(4,'little'))[0])
 flags=int(expected!=observed)+2*int(not finite(observed))+4*int(not finite(replacement))
 return replacement if flags==0 else 2**32+flags
def cases():
 old,new=0x3be90751,0x3a815df7;a=[[old,old,new],[new,new,old]]
 finite=[0,0x80000000,1,0x80000001,0x007fffff,0x00800000,0x3f800000,0xbf800000,0x7f7fffff,0xff7fffff]
 a += [[w,w,w] for w in finite]
 nonfinite=[0x7f800000,0xff800000,0x7fc00000,0xffc00000,0x7f800001,0xff800001,0x7fffffff,0xffffffff]
 a += [[w,w,0] for w in nonfinite];a += [[0x3f800000,0x3f800000,w] for w in nonfinite]
 a += [[0,0x80000000,0x3f800000],[0x3f800000,0x7f800000,0],[1,0,0x7f800000],[0,0x7f800000,0x7fc00000],[0x7f800000,0x7f800000,0x7fc00000]]
 assert len(a)==33 and len({tuple(x) for x in a})==33
 return [{'function':ENTRY,'arguments':x,'expected':{'status':'returned','values':[reference(x)]}} for x in a]
def main():
 core,assembly=program();rows=cases()
 outputs={'stage.core.json':enc(core),'stage.hia':assembly.encode(),'stage.workload.json':enc({'schema':'hepta.hia.agent.workload.v1','cases':rows,'warmup_iterations':0,'repetitions':1}),
 'objective.json':enc({'schema':'hepta.hia.agent.objective.v1','metric':'artifact_bytes','required_claims':['core_admission','behavior_equivalence','encoding_check','lowering_refinement'],'allow_unchanged':True,'min_improvement_ratio':0,'require_net_benefit':False}),
 'cost_policy.json':enc({'schema':'hepta.hia.agent.cost-policy.v1','external_costs':{'model_tokens':None,'model_wall_ns':None,'discovery_wall_ns':None},'external_costs_complete':False,'expected_invocations':'2'})}
 pins={}
 for name,data in outputs.items():
  with (ROOT/name).open('xb') as f:f.write(data)
  pins[name]={'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
 result={'schema':'wsp.f32-payload.input-preparation.v1','source':{'bytes':Path(__file__).stat().st_size,'sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()},'files':pins,
 'operations':21,'case_count':33,'expected_flags_present':sorted({r['expected']['values'][0]-2**32 for r in rows if r['expected']['values'][0]>=2**32}),
 'expected_future_native_calls':66,'expected_future_VM_calls':66,'warmups':0,'repetitions':1,'actual_HIA_import_verify_emit_evaluate_native_VM_calls':0,'actual_models_Actor_DP_fit_calls':0}
 with (ROOT/'INPUT_PREPARATION.json').open('xb') as f:f.write(enc(result))
 print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
