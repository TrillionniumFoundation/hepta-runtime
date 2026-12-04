"""Source-only conservative alias scan; never import project modules.

Copyright (c) 2026 Muvon Un Limited.
This records dynamic-name limitations. It is not an OS sandbox proof and is
not a substitute for the active worker audit or same-corpus execution.
"""
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'transitive-source'
INDEX = json.loads((ROOT / 'transitive-source-index.json').read_bytes())
MODULES = {}
FUNCTIONS = {}
CLASSES = {}

def pin(raw):
    return {'bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def imports(nodes):
    result = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names: result[a.asname or a.name.split('.')[0]] = {(a.name, '')}
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.name != '*': result[a.asname or a.name] = {(node.module or '', a.name)}
    return result

for path, expected in INDEX.items():
    raw = (SOURCE / path).read_bytes()
    assert pin(raw) == {k:expected[k] for k in ('bytes','sha256','git_blob')}, path
    if not path.startswith('scripts/') or path.count('/') != 1 or not path.endswith('.py'):
        continue
    name = Path(path).stem
    tree = ast.parse(raw)
    MODULES[name] = {'raw':raw, 'tree':tree, 'imports':imports(tree.body), 'path':path}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            FUNCTIONS[name,node.name] = node
        elif isinstance(node, ast.ClassDef):
            CLASSES[name,node.name] = node
            for method in node.body:
                if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    FUNCTIONS[name,node.name+'.'+method.name] = method

def canonical(target, visited=frozenset()):
    if target in visited: return set()
    mod, attr = target
    if (mod,attr) in FUNCTIONS or (mod,attr) in CLASSES or not attr: return {target}
    if mod not in MODULES: return {target}
    first, dot, rest = attr.partition('.')
    if first in MODULES[mod]['imports']:
        result = set()
        for m,n in MODULES[mod]['imports'][first]:
            result.update(canonical((m, n + ('.' if n and dot else '') + rest), visited|{target}))
        return result
    return {target}

def resolve(expr, mod, env, own=None):
    result = set()
    if isinstance(expr, ast.Name):
        if expr.id == 'self' and own and '.' in own:
            result = {(mod,own.split('.')[0])}
        elif expr.id in env:
            result = env[expr.id]
        elif (mod,expr.id) in FUNCTIONS or (mod,expr.id) in CLASSES:
            result = {(mod,expr.id)}
    elif isinstance(expr, ast.Attribute):
        for m,n in resolve(expr.value,mod,env,own):
            result.update(canonical((m,(n+'.' if n else '')+expr.attr)))
    elif isinstance(expr, ast.IfExp):
        result = resolve(expr.body,mod,env,own) | resolve(expr.orelse,mod,env,own)
    elif isinstance(expr, ast.Call):
        # Only class construction is assigned an instance target. Other
        # arbitrary return values remain explicitly unresolved.
        result = {target for target in resolve(expr.func,mod,env,own) if target in CLASSES}
        if isinstance(expr.func,ast.Name) and expr.func.id == 'dict':
            result |= set().union(*(resolve(v.value,mod,env,own) for v in expr.keywords)) if expr.keywords else set()
    elif isinstance(expr,(ast.Tuple,ast.List,ast.Set)):
        for elt in expr.elts: result |= resolve(elt,mod,env,own)
    elif isinstance(expr,ast.Dict):
        for value in expr.values: result |= resolve(value,mod,env,own)
    elif isinstance(expr,ast.Subscript):
        result = resolve(expr.value,mod,env,own)
    normalized = set()
    for target in result: normalized.update(canonical(target))
    return normalized

def bind(target, value, env, mod, own):
    if isinstance(target,ast.Name):
        found = resolve(value,mod,env,own)
        if found: env.setdefault(target.id,set()).update(found)
    elif isinstance(target,(ast.Tuple,ast.List)) and isinstance(value,(ast.Tuple,ast.List)) and len(target.elts)==len(value.elts):
        for left,right in zip(target.elts,value.elts): bind(left,right,env,mod,own)

WRITE = {'mkdir','makedirs','mkdtemp','mkstemp','TemporaryDirectory','NamedTemporaryFile',
         'write_bytes','write_text','unlink','remove','rmdir','rmtree','chmod','fchmod',
         'chown','utime','rename','replace','link','symlink','truncate','copyfile','copytree','copy2','copy','move'}
CACHE = {}
def scan(node, mod, own=None):
    key = (mod,own)
    if own is not None and key in CACHE: return CACHE[key]
    env = {k:set(v) for k,v in MODULES[mod]['imports'].items()}
    env.update(imports(ast.walk(node)))
    for _ in range(3):
        for n in ast.walk(node):
            if isinstance(n,ast.Assign):
                for target in n.targets: bind(target,n.value,env,mod,own)
            elif isinstance(n,ast.AnnAssign) and n.value is not None: bind(n.target,n.value,env,mod,own)
            elif isinstance(n,ast.For) and isinstance(n.iter,(ast.List,ast.Tuple)):
                for value in n.iter.elts: bind(n.target,value,env,mod,own)
    calls, writes, unresolved = set(), [], []
    for n in ast.walk(node):
        if not isinstance(n,ast.Call): continue
        targets = resolve(n.func,mod,env,own)
        for target in targets:
            if target in FUNCTIONS: calls.add(target)
            elif target in CLASSES and (target[0],target[1]+'.__init__') in FUNCTIONS:
                calls.add((target[0],target[1]+'.__init__'))
        if isinstance(n.func,ast.Attribute) and n.func.attr in WRITE:
            writes.append({'line':n.lineno,'call':ast.unparse(n)})
        if not targets and isinstance(n.func, (ast.Name,ast.Attribute,ast.Subscript)):
            unresolved.append({'line':n.lineno,'call':ast.unparse(n.func)})
    value = (sorted(calls),writes,unresolved)
    if own is not None: CACHE[key] = value
    return value

plan = json.loads((ROOT/'plan.json').read_bytes())['check_input_pins']
fn = FUNCTIONS['compare_hia_runtime_rust','check_input_pins']
records = []
for index in range(11,139):
    roots, _, _ = scan(fn.body[index],'compare_hia_runtime_rust')
    queue = [(key,['statement:'+str(index),'.'.join(key)]) for key in roots]
    seen = {}
    while queue:
        key,chain = queue.pop(0)
        if key in seen: continue
        calls,writes,dynamic = scan(FUNCTIONS[key],key[0],key[1])
        seen[key] = {'chain':chain,'writes':writes,'unresolved_calls':dynamic}
        queue.extend((other,chain+['.'.join(other)]) for other in calls if other not in seen)
    constructors = [v['chain'] for k,v in seen.items() if k==('hia_native_build','NativeBuild.__init__')]
    writes = [dict(function='.'.join(k),**v) for k,v in seen.items() if v['writes']]
    records.append({'statement':index,'old_group':plan['statements'][index]['owner'],
                    'resolved_functions':len(seen),'native_build_constructor_paths':constructors,
                    'mutation_sites':writes})
out = {'schema':'runtime.reader-service-constructor-static-audit.v1',
       'scope':'conservative source AST only; no project imports; dynamic Python not completely resolved; active read-only worker audit remains necessary',
       'all_source_files_verified':len(INDEX),'source_index':pin((ROOT/'transitive-source-index.json').read_bytes()),
       'sources':INDEX,'records':records,
       'constructor_statements':[r['statement'] for r in records if r['native_build_constructor_paths']]}
path = ROOT/'service-transitive-audit-v4.json'
path.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
print(json.dumps({'report':pin(path.read_bytes()),'constructor_statements':out['constructor_statements'],
                  'remaining121to138':[(r['statement'],r['resolved_functions'],[x['function'] for x in r['mutation_sites']]) for r in records if r['statement']>=121]}))
