"""Author exact pure HIA source selector from pinned detached workflow catalogue."""
from pathlib import Path
import ast,json,hashlib,sys
CORE,MANIFEST,OUT,SCHEMA=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from tools.generate_hia_selfhost import Builder,total_scalar_functions
from hepta.hia_agent_assembly import render_assembly,assemble_program
raw=MANIFEST.read_bytes();m=json.loads(raw);assert m['schema']=='hepta.runtime.audit.detached-native-workflow-catalogue.v3' and m['registered_or_installed'] is False
profiles=m['profiles'];assert len(profiles)==34
targets=sorted({p['target'] for p in profiles});purposes=sorted({p['purpose'] for p in profiles});scopes=sorted({p['scope'] for p in profiles});tokens=sorted({v for p in profiles for v in p['capabilities']});assert 64<len(tokens)<128
fields=[('operations',0,6),('export_count',6,5),('identifier_bytes',11,8),('source_bytes',19,13),('local_count',32,5),('relocation_count',37,5),('tasks_per_group',42,5)]
def packlimits(x):
 assert set(x)<={f[0] for f in fields}
 out=0
 for name,start,width in fields:
  v=x.get(name,0);assert type(v) is int and 0<=v<(1<<width);out|=v<<start
 return out
def packmeta(p):return targets.index(p['target'])+1|((purposes.index(p['purpose'])+1)<<8)|((scopes.index(p['scope'])+1)<<16)
rows=[{'id':p['profile'],'index':i,'meta':packmeta(p),'caps_low':sum(1<<tokens.index(x) for x in p['capabilities'] if tokens.index(x)<64),'caps_high':sum(1<<(tokens.index(x)-64) for x in p['capabilities'] if tokens.index(x)>=64),'limits':packlimits(p['limits'])} for i,p in enumerate(profiles)]
source='''def match(meta:u64,requires_low:u64,requires_high:u64,limits:u64,pm:u64,pc_low:u64,pc_high:u64,pl:u64) -> u64:
    if meta!=pm or (requires_low&pc_low)!=requires_low or (requires_high&pc_high)!=requires_high:
        return 0
'''
for name,start,width in fields:
 mask=(1<<width)-1;source+=f'    if ((limits>>{start})&{mask})>((pl>>{start})&{mask}):\n        return 0\n'
source+='    return 1\n\ndef profile_mask(meta:u64,requires_low:u64,requires_high:u64,limits:u64) -> u64:\n'
source+=f'''    if (meta>>24)!=0 or (requires_high>>{len(tokens)-64})!=0 or (limits>>47)!=0:
        return 18446744073709551615
    target=meta&255
    purpose=(meta>>8)&255
    scope=(meta>>16)&255
    if target==0 or target>{len(targets)} or purpose==0 or purpose>{len(purposes)} or scope==0 or scope>{len(scopes)}:
        return 18446744073709551615
'''
for i,tgt in enumerate(targets):
 expected=scopes.index(next(p['scope'] for p in profiles if p['target']==tgt))+1;source+=f'    if target=={i+1} and scope!={expected}:\n        return 18446744073709551615\n'
source+='    out=0\n'
for row in rows:source+=f"    if match(meta,requires_low,requires_high,limits,{row['meta']},{row['caps_low']},{row['caps_high']},{row['limits']})==1:\n        out=out|{1<<row['index']}\n"
source+='    return out\n'
nodes=ast.parse(source).body;names={n.name:n.name for n in nodes};types={n.name:([a.annotation.id for a in n.args.args],n.returns.id) for n in nodes};total=total_scalar_functions(nodes);functions=[]
for n in nodes:
 b=Builder(n,names,types,total);b.statements(n.body);functions.append({'name':n.name,'params':[b.param(v) for v in b.params],'returns':[b.returns],'effects':['trap'],'entry':'b0','blocks':b.blocks})
doc={'schema':'hepta.hia.program.v8','module':'detached_runtime_native_workflow_source_selector_v3','exports':['profile_mask'],'functions':functions}
OUT.write_text(render_assembly(doc));v=assemble_program(OUT.read_bytes());SCHEMA.write_text(json.dumps({'schema':'hepta.runtime.audit.native-workflow-selector-protocol.v2','manifest_sha256':hashlib.sha256(raw).hexdigest(),'targets':targets,'purposes':purposes,'scopes':scopes,'tokens':tokens,'packed_limits':fields,'rows':rows,'core_sha256':v.sha256,'actual_registered_or_installed':False},indent=2,sort_keys=True)+'\n');print(v.sha256)
