"""Offline read-only experiment description only. No registered MCP or execution."""
from pathlib import Path
import json,sys
from discover import make,query,X64,A64
TOOL={'name':'hia_source_machine_profiles','description':'Inspect explicit finite native source experiments and exact evidence. No installed capabilities, hardware inference, execution or ordinary default.','inputSchema':{'type':'object','properties':{'purpose':{'enum':['pure_dag','literal_dag','canonical_source','raw_simd','raw_fma','raw_mixed_tuple']},'target':{'enum':[X64,A64]},'scope':{'enum':['source_local_observed','source_emulated_observed']}},'required':['purpose','target','scope'],'additionalProperties':False}}
def dispatch(m,request):
 if type(request) is not dict or set(request)!={'name','arguments'} or request['name']!=TOOL['name']:return {'status':'REFUSED','reason':'unknown_description'}
 a=request['arguments']
 if type(a) is not dict or set(a)!=set(TOOL['inputSchema']['required']) or any(type(v) is not str for v in a.values()):return {'status':'REFUSED','reason':'shape'}
 result=query(m,**a)
 if result is None:return {'status':'REFUSED','reason':'not_observed_source_scope'}
 return {'status':'SOURCE_CANDIDATES_ONLY','result':result}
def cli(root,manifest,request):
 m=make(Path(root));assert Path(manifest).read_bytes()==(json.dumps(m,sort_keys=True,indent=2)+'\n').encode()
 if request=='--describe':return {'tools':[TOOL],'registered_or_installed':False}
 def unique(rows):
  x={}
  for k,v in rows:
   if k in x:raise ValueError('duplicate key')
   x[k]=v
  return x
 return dispatch(m,json.loads(Path(request).read_bytes(),object_pairs_hook=unique))
if __name__=='__main__':print(json.dumps(cli(*sys.argv[1:4]),sort_keys=True))
