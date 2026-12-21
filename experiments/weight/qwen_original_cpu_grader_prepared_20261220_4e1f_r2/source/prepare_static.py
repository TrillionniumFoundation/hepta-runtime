"""Metadata, AST and fixture preparation only; no original function is executed."""
from pathlib import Path
import ast,builtins,hashlib,importlib.util,json,os,symtable,sys
C=Path(__file__).resolve().parents[1]
def pin(p):
 b=p.read_bytes();return {"path":str(p),"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def save(p,x):
 with p.open("x") as f:json.dump(x,f,ensure_ascii=False,sort_keys=True,indent=2);f.write("\n")
core=["answer_text","_box_at","last_boxed","extract","mv","_timeouts","_parsed","is_correct"]
spec={"schema":"original-author-ast-projection-v1","source_commit":"4d09ba6d6a7e891dd8063974dfe81b3d78e3494f","sources":{},"body_and_decorator_transformations":0,"excluded_missing_import":"mcqa_loop_signals","claim":"exact selected original AST nodes; not a complete import of the unavailable author package"}
for file,fs,vs,ns in [("mathqa.py",core,["MATHVERIFY_PKGS","_BOX_FORMS","_MV"],["functools","os","re","sys","threading"]),("evaluate.py",["lenient_pred","lenient_correct"],[],[])]:
 p=C/"inputs/author"/file;b=p.read_bytes();text=b.decode();tree=ast.parse(text,filename=file);selected=[];nodes=[]
 for n in tree.body:
  label=None
  if isinstance(n,ast.Import) and len(n.names)==1 and n.names[0].name in ns:label="import:"+n.names[0].name
  elif isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in vs:label="assign:"+n.targets[0].id
  elif isinstance(n,ast.FunctionDef) and n.name in fs:label="function:"+n.name
  if label:
   first=min([n.lineno]+[d.lineno for d in getattr(n,"decorator_list",[])])
   raw=("\n".join(text.splitlines()[first-1:n.end_lineno])+"\n").encode()
   selected.append({"label":label,"lineno":n.lineno,"decorator_first_lineno":first,"end_lineno":n.end_lineno,"ast_sha256":hashlib.sha256(ast.dump(n,annotate_fields=True,include_attributes=False).encode()).hexdigest(),"exact_source_sha256":hashlib.sha256(raw).hexdigest(),"exact_source_bytes":len(raw)})
   nodes.append(n)
 assert len(nodes)==len(fs)+len(vs)+len(ns)
 table=symtable.symtable(text,file,"exec")
 def refs(scope):
  found={s.get_name() for s in scope.get_symbols() if s.is_global() and s.is_referenced()}
  for child in scope.get_children():found.update(refs(child))
  return found
 globals_used={x.get_name():sorted(refs(x)) for x in table.get_children() if x.get_name() in fs}
 allowed=set(fs+vs+ns)|set(dir(builtins))|({"Q"} if file=="evaluate.py" else set())
 assert not(set().union(*(set(v) for v in globals_used.values()))-allowed)
 compile(ast.Module(body=nodes,type_ignores=[]),file,"exec")
 spec["sources"][file]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"nodes":selected,"referenced_globals_by_function":globals_used}
save(C/"inputs/AST_PROJECTION.json",spec)
rows=[]
def add(i,t,a,p,n,c,l=None,f="stop"):
 rows.append({"id":i,"text":t,"answer":a,"finish_reason":f,"expected":{"pred":p,"boxes":n,"correct":c,"lenient_correct":c if l is None else l,"no_answer_finished":p is None and f!="length","cut":f=="length"}})
add("integer_correct",r"The result is \boxed{42}.","42","42",1,True)
add("integer_wrong",r"\boxed{42}","43","42",1,False)
add("fraction_decimal",r"\boxed{\frac{1}{2}}","0.5",r"\frac{1}{2}",1,True)
add("fraction_reduced",r"\boxed{\frac{2}{4}}","1/2",r"\frac{2}{4}",1,True)
add("sqrt_exact",r"\boxed{\sqrt{4}}","2",r"\sqrt{4}",1,True)
add("symbolic_equivalence",r"\boxed{x+x}","2*x","x+x",1,True)
add("negative_integer",r"\boxed{-3}","-3","-3",1,True)
add("last_boxed",r"\boxed{1}, corrected: \boxed{2}","2","2",2,True)
add("boxed_precedes_fbox_rule",r"\boxed{3}, then \fbox{4}","3","3",2,True)
add("fbox_only",r"\fbox{4}","4","4",1,True)
add("space_before_brace",r"\boxed { 7 }","7","7",1,True)
add("unbraced_dollar",r"\boxed 5$ continuing","5","5",1,True)
add("unbraced_newline","\\boxed 9\nignore","9","9",1,True)
add("unclosed_last_no_previous_fallback",r"\boxed{2} then \boxed{3","2",None,2,False,False)
add("no_answer","I cannot solve this.","8",None,0,False,False)
add("plain_final_secondary_only","Final Answer: 72","72",None,0,False,True)
add("wrong_box_not_rescued",r"\boxed{71}"+"\nFinal Answer: 72","72","71",1,False,False)
add("think_removed","<think>\\boxed{99}</think>\\boxed{5}","5","5",1,True)
add("last_think_boundary","<think>\\boxed{1}</think><think>\\boxed{2}</think>\\boxed{3}","3","3",1,True)
add("empty_box",r"\boxed{}","7",None,1,False,False)
add("truncated_with_correct_box",r"\boxed{9}","9","9",1,True,True,"length")
add("truncated_plain_secondary","9","9",None,0,False,True,"length")
add("unclosed_only_secondary",r"\boxed{9","9",None,1,False,True)
add("decimal_fraction",r"\boxed{0.5}",r"\frac{1}{2}","0.5",1,True)
assert len(rows)==len({x["id"] for x in rows})==24
save(C/"inputs/FIXTURES.json",{"schema":"original-grader-synthetic-fixtures-v1","status":"EXPECTED_RESULTS_PREPARED_NOT_EXECUTED","source":"hand-authored small grading cases; no benchmark/model responses","rows":rows,"fixture_count":24,"no_repair_after_observing_results":True})
requirements="math-verify==0.9.0 --hash=sha256:3703e7c4885354027fa84409d762a596a2906d1fd4deb78361876bd905a76194\nlatex2sympy2_extended==1.11.0 --hash=sha256:aebb77d52ce269e25028e4bea89ddb14d242ba36bcf7b636496fb5fd9728d234\nantlr4-python3-runtime==4.13.2 --hash=sha256:fe3835eb8d33daece0e799090eda89719dbccee7aa39ef94eed3818cafa5a7e8\n"
with (C/"inputs/ADDITIONS.requirements.txt").open("x") as f:f.write(requirements)
site=Path("/opt/codex/runtimes/codex-primary-runtime/dependencies/python/lib/python3.12/site-packages");files=[]
for n,v in [("sympy","1.14.0"),("mpmath","1.3.0")]:
 assert (C/"inputs/runtime"/(n+".CURRENT_RUNTIME.METADATA")).read_bytes()==(site/(n+"-"+v+".dist-info")/"METADATA").read_bytes()
 for p in sorted((site/n).rglob("*")):
  if p.is_file() and p.suffix!=".pyc":assert not p.is_symlink();files.append(pin(p))
 for p in sorted((site/(n+"-"+v+".dist-info")).rglob("*")):
  if p.is_file():files.append(pin(p))
stdlib={}
for n in ["ast","symtable","signal","threading","subprocess","zipfile","hashlib","json","resource","sysconfig"]:
 origin=importlib.util.find_spec(n).origin
 if origin not in ("built-in","frozen"):stdlib[n]=pin(Path(origin).resolve())
piproot=Path(importlib.util.find_spec("pip").origin).resolve().parent
profile={"status":"STATIC_PREPARE_PROFILE_NOT_IMPORT_QUALIFIED","python_version":sys.version,"executable":pin(Path(sys.executable).resolve()),"stdlib_sources":stdlib,"pip_python_sources":[pin(p) for p in sorted(piproot.rglob("*.py")) if p.is_file()],"existing_dependency_files":files,"existing_package_roots":{n:str(site/n) for n in ("sympy","mpmath")},"sympy_ground_types":os.environ.get("SYMPY_GROUND_TYPES"),"optional_gmpy2_flint_absent":all(importlib.util.find_spec(n) is None for n in ("gmpy2","flint")),"pyc_scope":"non-pyc package files and dist-info pinned; -B prevents writes; not a claim about historical bytecode","grader_imports":0,"grading_calls":0,"model_calls":0}
save(C/"inputs/runtime/STATIC_PYTHON_PROFILE.json",profile)
sources=[]
for p in sorted((C/"source").glob("*.py")):ast.parse(p.read_bytes(),filename=str(p));sources.append(pin(p))
save(C/"preparation/STATIC_AUDIT.json",{"status":"STATIC_NODE_GLOBAL_CLOSURE_AND_SCHEMA_PASS","selected_original_ast_nodes":18,"selected_original_functions":10,"original_nodes_executed":0,"declared_fixtures":24,"executed_fixtures":0,"grader_imports":0,"installations":0,"model_calls":0,"source_files_ast_parsed":sources,"reconstruction":"R1 temporary wrappers lost; R2 prepared entry rewritten, preserving original 18-node/24-case semantics. Not a byte-identical restoration of five R1 wrapper sources."})
print(json.dumps({"status":"STATIC_PREPARATION_COMPLETE","source_files":len(sources),"fixtures":24,"author_nodes":18,"existing_dependency_files":len(files),"existing_dependency_bytes":sum(x["bytes"] for x in files),"grading_calls":0}))

