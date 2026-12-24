from pathlib import Path
import json,sys
from discover import make,query,X,A,LOCAL,GUEST
TOOL={'name':'hia_source_workflow_profiles','description':'Inspect exact detached finite HIA source and evidence workflows, not an installed MCP tool or execution authority. Empty means not evidenced in this source catalogue.','inputSchema':{'type':'object','properties':{'purpose':{'enum':['front_end','machine_plan','container','numeric','macro']},'target':{'enum':[X,A]},'scope':{'enum':[LOCAL,GUEST]},'requires':{'type':'array','items':{'type':'string'},'uniqueItems':True},'limits':{'type':'object','additionalProperties':{'type':'integer','minimum':1}}},'required':['purpose','target','scope'],'additionalProperties':False}}
def dispatch(m,request):
 if type(request) is not dict or set(request)!={'name','arguments'} or request['name']!=TOOL['name']:return {'status':'REFUSED','reason':'unknown_description'}
 a=request['arguments']
 if type(a) is not dict or not set(TOOL['inputSchema']['required'])<=set(a)<=set(TOOL['inputSchema']['properties']):return {'status':'REFUSED','reason':'shape'}
 result=query(m,**a);return result if result is not None else {'status':'REFUSED','reason':'unsupported_source_scope_or_requirement'}
def cli(root,rt,manifest,request):
 actual=make(root,rt);assert Path(manifest).read_bytes()==(json.dumps(actual,indent=2,sort_keys=True)+'\n').encode()
 if request=='--describe':return {'tools':[TOOL],'registered_or_installed':False}
 def unique(rows):
  d={}
  for k,v in rows:
   if k in d:raise ValueError('duplicate')
   d[k]=v
  return d
 return dispatch(actual,json.loads(Path(request).read_bytes(),object_pairs_hook=unique))
if __name__=='__main__':print(json.dumps(cli(*sys.argv[1:5]),sort_keys=True))
