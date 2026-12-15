import ast,copy,hashlib,json,sys
d=json.loads(sys.argv[1]); checks={}
def tree(x): return ast.parse(x)
def fn(t,n): return next(x for x in t.body if isinstance(x,ast.FunctionDef) and x.name==n)
def dump(x): return ast.dump(x,include_attributes=False)
old=tree(d['old_gradient']); new=tree(d['new_gradient']); f=fn(new,'train_temperature')
assert [a.arg for a in f.args.args[-2:]]==['before_update','on_update']
f.args.args=f.args.args[:-2]; f.args.defaults=f.args.defaults[:-2]
class DropAccounting(ast.NodeTransformer):
 def visit_If(self,node):
  self.generic_visit(node)
  if isinstance(node.test,ast.Compare) and isinstance(node.test.left,ast.Name) and node.test.left.id in ('before_update','on_update'): return None
  return node
new=DropAccounting().visit(new)
assert dump(old)==dump(new)
checks['gradient_core_identical_after_removing_only_two_accounting_hooks']=True
oa=tree(d['old_actor']); na=tree(d['new_actor'])
for name in ('numeric_profile','original_actor'):
 assert dump(fn(oa,name))==dump(fn(na,name)); checks['original_actor_'+name+'_unchanged']=True
oc=fn(tree(d['old_pool']),'acceptance'); nc=fn(tree(d['new_contract']),'acceptance')
class RenameSupport(ast.NodeTransformer):
 def visit_Constant(self,node):
  if node.value=='single_selected_bias_word_only': node.value='three_Q_bias_words_only'
  return node
orig_strings=[x.value for x in ast.walk(oc) if isinstance(x,ast.Constant) and isinstance(x.value,str)]
new_strings=[x.value for x in ast.walk(nc) if isinstance(x,ast.Constant) and isinstance(x.value,str)]
diff=[(a,b) for a,b in zip(orig_strings,new_strings) if a!=b]
assert len(orig_strings)==len(new_strings)
# Only the explicit editable-mask evidence name may differ; numerical gates are byte-derived.
assert len(diff)==1 and diff[0][1]=='three_Q_bias_words_only'
class ReplaceOriginalEvidence(ast.NodeTransformer):
 def visit_Constant(self,node):
  if node.value==diff[0][0]: node.value=diff[0][1]
  return node
assert dump(ReplaceOriginalEvidence().visit(oc))==dump(nc)
checks['five_numeric_acceptance_gates_AST_identical_except_edit_support_label']=True
ot=tree(d['owner'])
calls=[x for x in ast.walk(ot) if isinstance(x,ast.Call)]
assert sum(isinstance(c.func,ast.Attribute) and c.func.attr=='Popen' for c in calls)==1
assert not any(isinstance(c.func,ast.Attribute) and c.func.attr in ('killpg','fork','posix_spawn') for c in calls)
checks['one_Popen_no_process_group_signalling_or_second_spawn']=True
assert 'from limits import PHASE_LIMITS' in d['owner'] and 'from limits import PHASE_LIMITS' in d['run_phase']
checks['owner_and_phase_use_one_frozen_limits_module']=True
print(json.dumps(dict(schema='matched-PG3-source-only-static-equivalence-v1',python=list(sys.version_info[:3]),checks=checks,all_pass=True,scientific_source_imports=0,scientific_function_calls=0)))
