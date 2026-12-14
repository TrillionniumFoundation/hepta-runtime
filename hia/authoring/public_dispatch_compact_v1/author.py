#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author exact-name HIA dispatch from its complete pinned predecessor language."""
import argparse, ast, copy, hashlib, json, types
from pathlib import Path
HERE = 'authoring/public_dispatch_compact_v1/'
SOURCE = 'native/public_dispatch_compact_frontend_v1.hepta'
COMPOSITION = HERE + 'frontend_composition.json'
PSEUDO = HERE + 'selector.pseudo'
PRIOR = 'native/public_process_wait_frontend_v1.hepta'
POLICY = 'authoring/public_process_wait_v1/frontend.pseudo'
PRIOR_COMPOSITION = 'authoring/public_process_wait_v1/generated-components/public_process_wait_frontend_v1_composition.json'
CONSTANTS = 'authoring/public_service_status_v1/retained_frontend/constants.json'
SUPPORT = 'authoring/public_publication_v1/source_support.py'
INPUTS = {PRIOR: (437987, 'a5028541257c67855211c228440f110ad3404e6691b3b1c7267051ef06bae70e'), POLICY: (6804, '09c1cceb673d0c96c8164d22b63559e1f5768346fe3125fff443a527169a7cf1'), PRIOR_COMPOSITION: (25279, '238902f6379dd3ac55888673636603d408e8c77cd9e477729dace21823a3cac0'), CONSTANTS: (850, '3a4c9fc4a074e444fbccf833e917d2f140ebe3e2d4e2a8df6f700cb6a916195c'), SUPPORT: (10613, '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8')}

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def same(node, expression):
    return ast.dump(node) == ast.dump(ast.parse(expression).body[0].value)

def integer(node):
    require(isinstance(node, ast.Constant) and type(node.value) is int and (node.value >= 0), 'nonliteral nonnegative integer required')
    return node.value

def flatten(node, kind):
    if isinstance(node, ast.BinOp) and isinstance(node.op, kind):
        return flatten(node.left, kind) + flatten(node.right, kind)
    return [node]

def literal_domain(pseudo, constants):
    tree = ast.parse(pseudo)
    require(len(tree.body) == 1 and isinstance(tree.body[0], ast.FunctionDef), 'one selector function required')

    class Bind(ast.NodeTransformer):

        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                require(type(constants[node.id]) is int, 'noninteger selector constant')
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    function = Bind().visit(tree.body[0])
    require(function.name == 'tool_kind' and (not function.decorator_list) and ([p.arg for p in function.args.args] == ['w', 'at', 'size']) and ([p.annotation.id for p in function.args.args] == ['mutbuf', 'u64', 'u64']) and (function.returns.id == 'u64'), 'selector signature differs')
    expected = ast.parse('kind=0\nif kind!=0:\n    return kind\nreturn retained_read_tool_kind(w,at,size)').body
    require(ast.dump(function.body[0]) == ast.dump(expected[0]) and all((ast.dump(a) == ast.dump(b) for a, b in zip(function.body[-2:], expected[1:], strict=True))), 'selector initial state or complete fallback differs')
    domain, sizes = ({}, set())
    for group in function.body[1:-2]:
        require(isinstance(group, ast.If) and (not group.orelse) and isinstance(group.test, ast.Compare) and (len(group.test.ops) == 1) and isinstance(group.test.ops[0], ast.Eq) and same(group.test.left, 'size'), 'selector contains a nonliteral size group')
        size = integer(group.test.comparators[0])
        require(0 < size <= 24 and size not in sizes, 'repeated or excessive literal size')
        sizes.add(size)
        pending, assigned = (None, set())
        for position, statement in enumerate(group.body):
            require(isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name), 'unexpected selector statement')
            name, expression = (statement.targets[0].id, statement.value)
            if pending is not None:
                require(name == 'kind' and same(expression, 'choose(' + pending + '!=0,' + pending + ',kind)'), 'selector temporary merge differs')
                pending = None
                continue
            require(position == 0 and name == 'kind' or (name != 'kind' and name not in assigned), 'selector assignment order differs')
            assigned.add(name)
            if name != 'kind':
                pending = name
            for term in flatten(expression, ast.Add):
                raw, covered, selectors = (bytearray(size), set(), [])
                for factor in flatten(term, ast.Mult):
                    require(isinstance(factor, ast.Call) and same(factor.func, 'choose') and (not factor.keywords) and (len(factor.args) == 3) and (integer(factor.args[2]) == 0), 'selector product is not exact')
                    condition, selected = (factor.args[0], integer(factor.args[1]))
                    require(selected > 0, 'nonpositive selector value')
                    if selected != 1:
                        selectors.append(selected)
                    require(isinstance(condition, ast.Compare) and len(condition.ops) == 1 and isinstance(condition.ops[0], ast.Eq) and (len(condition.comparators) == 1), 'selector comparison differs')
                    load = condition.left
                    require(isinstance(load, ast.Call) and isinstance(load.func, ast.Name) and (load.func.id in ('get', 'byte')) and (len(load.args) == 2) and (not load.keywords) and same(load.args[0], 'w'), 'selector load differs')
                    at = load.args[1]
                    if same(at, 'at'):
                        offset = 0
                    else:
                        require(isinstance(at, ast.BinOp) and isinstance(at.op, ast.Add) and same(at.left, 'at'), 'selector position differs')
                        offset = integer(at.right)
                    width = 8 if load.func.id == 'get' else 1
                    value = integer(condition.comparators[0])
                    require(offset + width <= size and value < 1 << width * 8, 'selector load exceeds literal')
                    for at, byte in enumerate(value.to_bytes(width, 'little'), offset):
                        require(at not in covered or raw[at] == byte, 'inconsistent overlapping literal')
                        raw[at] = byte
                        covered.add(at)
                require(covered == set(range(size)) and len(selectors) == 1 and (14 <= selectors[0] <= 45), 'selector does not cover one complete literal')
                tool = raw.decode('ascii')
                require(tool not in domain, 'overlapping literal terms')
                domain[tool] = selectors[0]
        require(pending is None, 'unmerged selector temporary')
    require(len(domain) == 26 and len(set(domain.values())) == 26, 'complete literal domain differs')
    return dict(sorted(domain.items()))

def selector_policy(domain):
    lines = ['def tool_kind(w:mutbuf,at:u64,size:u64) -> u64:', '    kind=0']
    for name, selected in sorted(domain.items()):
        raw = name.encode('ascii')
        require(0 < len(raw) <= 24, 'literal exceeds matcher')
        padded = raw.ljust(24, b'\x00')
        words = [int.from_bytes(padded[at:at + 8], 'little') for at in range(0, 24, 8)]
        fields = ','.join(map(str, [len(raw), *words]))
        lines.append('    kind=choose(tool_name_matches(w,at,size,' + fields + '),' + str(selected) + ',kind)')
    lines.extend(['    if kind!=0:', '        return kind', '    return retained_read_tool_kind(w,at,size)', '', 'def tool_name_matches(w:mutbuf,at:u64,size:u64,wanted:u64,first:u64,second:u64,third:u64) -> bool:', '    if size!=wanted:', '        return False', '    i=0', '    while i<size:', '        word=choose(i<8,first,choose(i<16,second,third))', '        if byte(w,at+i)!=((word>>((i&7)*8))&255):', '            return False', '        i=i+1', '    return True', ''])
    return '\n'.join(lines).encode()

def generate(root, hepta):
    root = Path(root).resolve(strict=True)
    captured = {}
    for name, expected in INPUTS.items():
        path = root / name
        require(path.resolve(strict=True) == path and (not path.is_symlink()) and (path.stat().st_nlink == 1), 'canonical predecessor required')
        raw = path.read_bytes()
        require((len(raw), pin(raw)['sha256']) == expected, 'complete predecessor differs: ' + name)
        captured[name] = raw
    support = types.ModuleType('compact_dispatch_source_support')
    support.__file__ = str(root / SUPPORT)
    exec(compile(captured[SUPPORT], support.__file__, 'exec', dont_inherit=True), support.__dict__)
    api = support.tools(Path(hepta))
    composition = json.loads(captured[PRIOR_COMPOSITION])
    original = captured[PRIOR]
    require(composition['source'] == pin(original), 'predecessor composition differs')
    policy = captured[POLICY].decode().split('\ndef prepare(', 1)[0]
    constants = json.loads(captured[CONSTANTS])
    before = api[3](original).as_dict()
    replay, _, _ = support.compile_delta(api, original, composition['aliases'], policy, constants, before['module'])
    require(replay == original, 'whole original selector policy replay differs')
    domain = literal_domain(policy, constants)
    pseudo = selector_policy(domain)
    raw, aliases, proof = support.compile_delta(api, original, composition['aliases'], pseudo.decode(), {}, 'runtime_public_compact_dispatch_v1')
    restored = copy.deepcopy(api[3](raw).as_dict())
    index = int(composition['aliases']['tool_kind'][1:])
    require(index == 29 and proof['generated_functions'] == ['f29', 'f103'] and (len(proof['retained_exact_functions']) == 102), 'function change domain differs')
    restored['module'] = before['module']
    restored['functions'][index] = before['functions'][index]
    require(restored['functions'][-1]['name'] == 'f103', 'matcher is not final')
    restored['functions'].pop()
    require(api[4](restored).encode() == original, 'whole original frontend inverse differs')
    require((proof['functions'], proof['blocks'], proof['operations']) == (104, 1518, 6800), 'compact layout differs')
    require(pin(raw) == {'bytes': 415387, 'sha256': '2e1d10efd0a21dc8c3c58e00dda599435b6a8a4b6da72e3e3a29666703067a9f'}, 'recovered HIA source differs from the previously observed component')
    proof.update(schema='hepta.runtime.public-compact-dispatch-source.v1', aliases=aliases, prior=pin(original), prior_source=PRIOR, literal_domain=domain, inputs={name: pin(body) for name, body in captured.items()}, policy_source=PSEUDO, policy=pin(pseudo), fallback_function=aliases['retained_read_tool_kind'], whole_original_source_reproduced=True, whole_original_source_inverse_exact=True, predecessor_match_language_exhaustively_derived=True, exact_byte_match=True, original_compiler_limits_changed=False, public_route_qualified=False, complete_cold_qualified=False, installed_effects_qualified=False, native_qualified=False, whole_runtime_replaced=False)
    for name, expected in captured.items():
        require((root / name).read_bytes() == expected, 'predecessor changed during authoring')
    return {PSEUDO: pseudo, SOURCE: raw, COMPOSITION: encoded(proof)}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--hepta', type=Path, required=True)
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    generated = generate(a.runtime, a.hepta)
    for name, raw in generated.items():
        path = a.runtime / name
        if a.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        require(path.read_bytes() == raw, 'generated dispatcher differs: ' + name)
    proof = json.loads(generated[COMPOSITION])
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations', 'public_route_qualified')}, sort_keys=True))
if __name__ == '__main__':
    main()
