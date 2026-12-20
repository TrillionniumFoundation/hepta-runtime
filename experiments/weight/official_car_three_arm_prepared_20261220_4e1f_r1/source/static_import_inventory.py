"""Inspect pinned Python syntax only. No Kinetix/JAX module is imported."""
from pathlib import Path
import ast
import hashlib
import json
import sys

ROOT = Path(__file__).resolve().parents[1]

def imports(tree):
    eager = []
    lazy = []
    def visit(node, in_function=False):
        in_function = in_function or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
        if isinstance(node, ast.Import):
            for item in node.names:
                (lazy if in_function else eager).append(item.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                raise ValueError('Relative import requires explicit review')
            if node.module:
                (lazy if in_function else eager).append(node.module)
                (lazy if in_function else eager).extend(node.module + '.' + x.name for x in node.names)
        for child in ast.iter_child_nodes(node):
            visit(child, in_function)
    visit(tree)
    return eager, lazy

def inventory():
    known = set(json.loads((ROOT / 'references/KINETIX_PYTHON_PATHS.json').read_bytes()))
    base = ROOT / 'references/kinetix'
    queue = ['kinetix.environment.env', 'kinetix.models.actor_critic', 'kinetix.util.saving']
    seen = set()
    missing = set()
    external = {}
    files = {}
    def enqueue(mod):
        parts = mod.split('.')
        for i in range(1, len(parts)):
            p = '/'.join(parts[:i]) + '/__init__.py'
            if p in known:
                queue.append(p)
        for p in (mod.replace('.', '/') + '.py', mod.replace('.', '/') + '/__init__.py'):
            if p in known:
                queue.append(p)
                break
    while queue:
        item = queue.pop(0)
        if not item.endswith('.py'):
            enqueue(item)
            continue
        if item in seen:
            continue
        seen.add(item)
        p = base / item
        if not p.is_file():
            missing.add(item)
            continue
        data = p.read_bytes()
        eager, lazy = imports(ast.parse(data, filename=item))
        files[item] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                       'module_scope_imports': eager, 'function_scope_imports': lazy}
        for module in eager:
            if module.startswith('kinetix.') or module == 'kinetix':
                enqueue(module)
            else:
                package = module.split('.')[0]
                external.setdefault(package, set()).add(item)
    return {
        'status': 'STATIC_IMPORT_REVIEW_ONLY',
        'environment_imports': 0, 'model_forward_calls': 0, 'simulation_steps': 0,
        'kinetix_commit': '80ee9c292837c825cafaf9889323fdcc212efd1b',
        'files': files,
        'missing_source_files': sorted(missing),
        'external_module_scope_imports': {k: {'stdlib_in_observed_Python': k in sys.stdlib_module_names,
                                             'imported_by': sorted(v)} for k, v in sorted(external.items())},
        'limits': ['Module-scope conditional imports are conservative syntax evidence, not observed runtime dependencies.',
                   'External packages and their transitive metadata are not resolved or installed here.',
                   'Lazy imports are listed per file and need review for each future selected API path.'],
    }

if __name__ == '__main__':
    result = inventory()
    output = Path(sys.argv[1])
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x') as f:
        json.dump(result, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write('\n')
    print(json.dumps({'output': str(output), 'source_files_read': len(result['files']),
                      'missing_source_files': result['missing_source_files'],
                      'external_packages': [k for k, v in result['external_module_scope_imports'].items() if not v['stdlib_in_observed_Python']],
                      'new_environment_imports': 0}))
