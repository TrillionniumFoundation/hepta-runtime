import ast,hashlib,json,re,sys
raw=sys.stdin.buffer.read(1048577)
assert len(raw)<=1048576 and not sys.stdin.buffer.read(1)
data=json.loads(raw)
assert data['schema']=='hepta.runtime.current-candidate-source-preflight.v1'
source=data['source'].encode()
scope={'hashlib':hashlib,'json':json,'re':re}
module=ast.parse(source)
names={'require','pin','read_json','candidate','catalogs'}
nodes=[node for node in module.body if isinstance(node,ast.FunctionDef) and node.name in names or isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id in {'SCHEMA','PROFILE','HIA_TOOLS'} for t in node.targets)]
assert len(nodes)==8
assert not any(isinstance(n,(ast.Import,ast.ImportFrom)) for node in nodes for n in ast.walk(node))
exec(compile(ast.Module(body=nodes,type_ignores=[]),'<original-runtime902-source-selector>','exec'),scope)
old=data['old_selector'];new=data['new_selector']
assert hashlib.sha256(old.encode()).hexdigest()=='e08191544536ff1e0c87ff20baac3c8123de48657dc1b8239b604aa246281d37'
assert new==old.replace('b0dd70ffeb9faf3190257f13b1ecac966e357c10',data['expected_hepta']).replace('8039ff62c9faa32389578313c3dedf38d4759100',data['expected_tree'])
selected=scope['candidate'](scope['read_json'](new))
assert selected['commit']==data['expected_hepta'] and selected['tree']==data['expected_tree']
catalogs=scope['catalogs'](selected,*[data[k].encode() for k in ('hepta_catalog','runtime_catalog','deployment_catalog')])
assert selected['catalog_sha256']=='bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26'
print(json.dumps({'schema':'hepta.runtime.current-candidate-source-preflight-result.v1','passed':True,'runtime_parent':data['runtime_parent'],'selected':selected,'catalogs':catalogs,'input':scope['pin'](raw),'source':scope['pin'](source),'old_selector':scope['pin'](old.encode()),'new_selector':scope['pin'](new.encode()),'selector_shape_and_complete_catalog_only':True,'native_images_executed':0,'business_requests_replayed':0,'whole_candidate_or_release_qualified':False},sort_keys=True))
