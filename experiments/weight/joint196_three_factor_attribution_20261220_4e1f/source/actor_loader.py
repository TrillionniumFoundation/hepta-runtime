"""Load unchanged original Actor and two feature functions, without old main/context."""
from pathlib import Path
import ast,hashlib
from attribution_core import need
def only_definition(raw,name,namespace,filename):
    tree=ast.parse(raw,filename=filename)
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name==name]
    need(len(nodes)==1,"one original definition")
    need(not nodes[0].decorator_list,"no decorators")
    if isinstance(nodes[0],ast.FunctionDef):
        need(not nodes[0].args.defaults and all(x is None for x in nodes[0].args.kw_defaults),"no executable defaults")
    exec(compile(ast.Module(body=nodes,type_ignores=[]),filename,"exec"),namespace)
    return namespace[name]
def load_actor(np,source_root,pins,counter):
    root=Path(source_root);raw={}
    need(set(pins)=={"legacy_task.py","joint_task.py","joint_deploy.py"},"exact Actor source closure")
    for name,rec in pins.items():
        b=(root/name).read_bytes()
        need(len(b)==rec["bytes"] and hashlib.sha256(b).hexdigest()==rec["sha256"],"original source pin")
        raw[name]=b;counter["actor_source_reads"]+=1
    old=only_definition(raw["legacy_task.py"],"public_features",{"np":np},str(root/"legacy_task.py"))
    pub=only_definition(raw["joint_task.py"],"public_features",{"np":np,"legacy_public_features":old},str(root/"joint_task.py"))
    tree=ast.parse(raw["joint_deploy.py"],filename=str(root/"joint_deploy.py"))
    nodes=[n for n in tree.body if getattr(n,"name",None) in ("prior_mass","NumpyPolicy") or isinstance(n,ast.Assign)]
    need({n.name for n in nodes if isinstance(n,(ast.FunctionDef,ast.ClassDef))}=={"prior_mass","NumpyPolicy"},"unchanged Actor closure")
    cls=next(n for n in nodes if isinstance(n,ast.ClassDef))
    pred=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=="predict")
    need(sum(isinstance(n,ast.MatMult) for n in ast.walk(pred))==2,"original two-matmul head")
    for n in nodes:
        if isinstance(n,ast.Assign):
            need(all(isinstance(t,ast.Name) and t.id in ("SCHEMA","THRESHOLDS") for t in n.targets),"literal original constants")
            ast.literal_eval(n.value)
    ns={"np":np,"public_features":pub}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(root/"joint_deploy.py"),"exec"),ns)
    counter["original_actor_AST_loads"]+=1
    return ns["NumpyPolicy"]

