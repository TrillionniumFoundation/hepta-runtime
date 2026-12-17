#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Specialize the current Runtime catalog into private HIA schema data cores."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

PINNED = {
    'tools/generate_hia_agent_schema.py': 'fe657a20878e981dd00face95a2b2b9be613954f9374889d3a8d1dabd68318eb',
    'tools/generate_hia_worker_request.py': '24a709ce604248a1f67030a5c1a6533b32ccdbc185e1264699e265a2d115314d',
    'tools/generate_hia_json_decode.py': 'f5cd30229bc0cf205f62ed1fd3439b8263ed14817cdc120a365ccbdc48380313',
}
CATALOG = 'ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
CONTRACT = 'b2f4d999b837a1a6874afe46f5c77933cb191792f8355e693c5d72c92a5d931f'
MAXIMUM = '18446744073709551615'

SERIALIZED = r'''
def runtime_string_size(w:mutbuf, start:u64, size:u64) -> u64:
    total = 2
    at = 0
    while at < size:
        unit = byte(w, start + at)
        if unit == 34 or unit == 92 or unit == 8 or unit == 9 or unit == 10 or unit == 12 or unit == 13:
            total = total + 2
        elif unit < 32:
            total = total + 6
        else:
            total = total + 1
        at = at + 1
    return total

def runtime_number_size(s:readbuf, w:mutbuf, node:u64) -> u64:
    start = get(w, node + 24)
    size = get(w, node + 32)
    if get(w, node) == 3:
        if size == 2 and byte(s, start) == 45 and byte(s, start + 1) == 48:
            return 4
        return size
    if widen(decimal_convert(s, w, start, size)) != 8:
        return 4294967295
    bits = get(w, length(w) - 8192 + 8000)
    exponent = (bits >> 52) & 2047
    if exponent == 0:
        return choose((bits >> 63) != 0, 4, 3)
    if exponent < 1023 or exponent > 1053:
        return 4294967295
    value = (4503599627370496 | (bits & 4503599627370495)) >> (1075 - exponent)
    size = 3
    threshold = 10
    while value >= threshold:
        threshold = threshold * 10
        size = size + 1
    return size

def runtime_serialized_size(s:readbuf, w:mutbuf) -> u64:
    count = get(w, 8)
    total = 0
    index = 0
    while index < count:
        node = 64 + index * 56
        kind = get(w, node)
        if kind == 0 or kind == 2:
            total = total + 4
        elif kind == 1:
            total = total + 5
        elif kind == 3 or kind == 7:
            total = total + runtime_number_size(s, w, node)
        elif kind == 4:
            total = total + runtime_string_size(w, get(w, node + 24), get(w, node + 32))
        else:
            children = get(w, node + 32)
            total = total + 2
            if children > 0:
                total = total + children - 1
            if kind == 6:
                child = get(w, node + 24)
                while child != 18446744073709551615:
                    member = 64 + child * 56
                    total = total + 1 + runtime_string_size(w, get(w, member + 40), get(w, member + 48))
                    child = get(w, member + 16)
        index = index + 1
    return total
'''

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def verify_input_numeric_domain(schema):
    if isinstance(schema, dict):
        if schema.get('type') in ('integer', 'number'):
            require(schema['type'] == 'integer' and type(schema.get('minimum')) is int
                    and type(schema.get('maximum')) is int
                    and 0 <= schema['minimum'] <= schema['maximum'] <= 100000000,
                    'serialized-number domain changed')
        for value in schema.values():
            verify_input_numeric_domain(value)
    elif isinstance(schema, list):
        for value in schema:
            verify_input_numeric_domain(value)

def runtime_program(author, raw, profile):
    is_input = profile.startswith('input_')
    def normalize(value):
        if isinstance(value, dict):
            return {key: normalize(child) for key, child in value.items()
                    if key not in ('$schema', 'description', 'title')}
        if isinstance(value, list):
            return [normalize(child) for child in value]
        return value
    class RuntimeCatalog(author.Catalog):
        def add(self, schema):
            return super().add(normalize(schema))
        def function(self, name, schema):
            if 'const' in schema and schema['const'] is None:
                schema = dict(schema)
                del schema['const']
                schema['allOf'] = [{'type': 'null'}, *schema.get('allOf', [])]
            return super().function(name, schema)
    catalog = RuntimeCatalog()
    roles = []
    for role, tool in enumerate(json.loads(raw)['tools'], 1):
        selected = (profile == 'input_io' and role <= 5) or (profile == 'input_control' and role >= 6) or (profile.startswith('verify_') and role == 7) or (profile == 'emit' and role == 8) or (profile == 'response' and role not in (7, 8))
        if selected:
            schema = copy.deepcopy(tool['inputSchema' if is_input else 'outputSchema'])
            if profile.startswith('verify_'):
                result = schema['properties']['result']
                require(len(result['allOf']) == 1 and set(result['allOf'][0]) == {'if', 'then', 'else'}, 'verification factorization differs')
                condition = result['allOf'][0]
                if profile == 'verify_base':
                    del result['allOf']
                else:
                    branch = 'then' if profile == 'verify_typed' else 'else'
                    schema = {'properties': {'result': {'if': condition['if'], branch: condition[branch]}}}
            roles.append((role, catalog.add(schema)))
    dispatch = ['def dispatch_schema(s:readbuf, w:mutbuf, role:u64) -> u64:']
    for role, rule in roles:
        dispatch += [f'    if role == {role}:', f'        return 1 - {rule}(s, w, 64)']
    dispatch += ['    return 4294967293']
    uri = b'hia://artifacts/'
    helpers = author.HELPERS.replace('URI_HEAD', str(int.from_bytes(uri[:8], 'little'))).replace('URI_TAIL', str(int.from_bytes(uri[8:], 'little')))
    rules = [rule for _, rule in catalog.rules.values()]
    numeric = is_input or any('integer_between(' in rule for rule in rules)
    if not numeric:
        helpers = helpers[:helpers.index('\ndef integer_between(')]
    require(max(catalog.symbols.values()) < 64, 'enum bitmap capacity exceeded')
    source = '\n'.join((author.ENTRY, '\n'.join(dispatch),
        author.table('pinned_catalog', [(1, hashlib.sha256(raw).hexdigest())]),
        author.table('property_key', [(code, key) for key, code in catalog.keys.items()]),
        author.table('value_symbol', [(code, value) for value, code in catalog.symbols.items()]),
        helpers, *rules, author.data_source(), author.decimal_program() if numeric else ''))
    source = source.replace('SCHEMA_AUXILIARY_BYTES', '8192').replace('SCHEMA_MINIMUM_WORKSPACE', '8320')
    require(source.count('put(o, 48, 262144)') == 1, 'node admission point changed')
    source = source.replace('put(o, 48, 262144)', 'put(o, 48, runtime_node_bound(s))')
    source += '\n' + "\ndef runtime_node_bound(s:readbuf) -> u64:\n    count = 0\n    at = 0\n    quoted = False\n    escaped = False\n    while at < length(s):\n        unit = byte(s, at)\n        if quoted:\n            if escaped:\n                escaped = False\n            elif unit == 92:\n                escaped = True\n            elif unit == 34:\n                quoted = False\n        else:\n            if unit == 34:\n                quoted = True\n                count = count + 1\n            elif unit != 32 and unit != 9 and unit != 10 and unit != 13:\n                count = count + 1\n        if count >= 262144:\n            return 262144\n        at = at + 1\n    return choose(count == 0, 1, count)\n"
    tree = ast.parse(source)
    nodes = {node.name: node for node in tree.body}
    original_pattern = ast.get_source_segment(source, nodes['pattern'])
    hosted = "    # The hosted regex's final dollar sign also matches before a final LF.\n    if size > 0 and byte(w, start + size - 1) == 10:\n        size = size - 1\n"
    # ast.get_source_segment excludes leading comments but retains this interior block.
    require(original_pattern.count(hosted) == 1, 'hosted LF rule changed')
    pattern = original_pattern.replace(hosted, '')
    needle = '        return digits(w, start, size)'
    words = [int.from_bytes(MAXIMUM.encode()[start:start + 8], 'little') for start in (0, 8, 16)]
    lines = ['        if digits(w, start, size) == 0:', '            return 0', '        if size == 20:',
        '            index = 0', '            while index < 20:', '                if index < 8:',
        f'                    bound = ({words[0]} >> (index * 8)) & 255',
        '                elif index < 16:', f'                    bound = ({words[1]} >> ((index - 8) * 8)) & 255',
        '                else:', f'                    bound = ({words[2]} >> ((index - 16) * 8)) & 255',
        '                unit = byte(w, start + index)', '                if unit < bound:', '                    return 1',
        '                if unit > bound:', '                    return 0', '                index = index + 1', '        return 1']
    require(pattern.count(needle) == 1, 'decimal pattern rule changed')
    pattern = pattern.replace(needle, '\n'.join(lines))
    tree.body[tree.body.index(nodes['pattern'])] = ast.parse(pattern).body[0]
    entry = nodes['agent_schema']
    at = next(i for i, node in enumerate(entry.body)
              if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
              and node.targets[0].id == 'role')
    condition = ' and '.join(f'role != {role}' for role, _ in roles)
    entry.body[at + 1:at + 1] = ast.parse('if ' + condition + ':\n    return 4294967293').body
    if is_input:
        require(isinstance(entry.body[-1], ast.Return), 'entry result changed')
        entry.body[-1:] = ast.parse('admission = dispatch_schema(s, w, role)\nif admission != 0:\n    return admission\nserialized = runtime_serialized_size(s, w)\nput(o, 120, serialized)\nif serialized > 524288:\n    return 1\nreturn 0').body
        tree.body.extend(ast.parse(SERIALIZED).body)
    # Inline only total zero/one leaf rules. This keeps current catalog programs
    # within the existing compiler limits without changing those limits.
    for _ in range(16):
        inline = {}
        for node in tree.body:
            if not node.name.startswith('rule_'):
                continue
            if len(node.body) == 1 and isinstance(node.body[0], ast.Return) and isinstance(node.body[0].value, ast.Constant) and node.body[0].value.value in (0, 1):
                inline[node.name] = (node, node.body[0].value)
            elif len(node.body) == 2 and isinstance(node.body[0], ast.If) and not node.body[0].orelse and len(node.body[0].body) == 1 and isinstance(node.body[0].body[0], ast.Return) and isinstance(node.body[0].body[0].value, ast.Constant) and node.body[0].body[0].value.value == 0 and isinstance(node.body[1], ast.Return) and isinstance(node.body[1].value, ast.Constant) and node.body[1].value.value == 1:
                inline[node.name] = (node, ast.Call(func=ast.Name(id='choose', ctx=ast.Load()), args=[copy.deepcopy(node.body[0].test), ast.Constant(0), ast.Constant(1)], keywords=[]))
        if not inline:
            break
        class Inline(ast.NodeTransformer):
            def visit_Call(self, node):
                node = self.generic_visit(node)
                if not isinstance(node.func, ast.Name) or node.func.id not in inline:
                    return node
                function, expression = inline[node.func.id]
                bindings = {argument.arg: value for argument, value in zip(function.args.args, node.args)}
                class Bind(ast.NodeTransformer):
                    def visit_Name(self, name):
                        return copy.deepcopy(bindings.get(name.id, name))
                return ast.copy_location(self.visit(Bind().visit(copy.deepcopy(expression))), node)
        tree.body = [Inline().visit(node) for node in tree.body if node.name not in inline]
    functions_by_name = {node.name: node for node in tree.body}
    live, pending = set(), ['agent_schema']
    while pending:
        name = pending.pop()
        if name in live:
            continue
        live.add(name)
        pending.extend(node.func.id for node in ast.walk(functions_by_name[name])
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in functions_by_name and node.func.id not in live)
    tree.body = [node for node in tree.body if node.name in live]
    ast.fix_missing_locations(tree)
    names = {node.name: f'f{index}' for index, node in enumerate(tree.body)}
    signatures = {node.name: ([arg.annotation.id for arg in node.args.args], node.returns.id) for node in tree.body}
    total = author.total_scalar_functions(tree.body)
    functions = []
    for node in tree.body:
        builder = author.LinkerBuilder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append({'name': names[node.name], 'params': [builder.param(p) for p in builder.params],
                          'returns': [builder.returns], 'effects': ['read', 'write', 'trap'],
                          'entry': 'b0', 'blocks': builder.blocks})
    program = author.compact_authoring_cfg({'schema': 'hepta.hia.program.v8',
        'module': 'runtime_current_schema_' + profile + '_v1', 'functions': functions})
    return program, ast.unparse(tree) + '\n'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'runtime', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'use isolated Python without bytecode')
    args.hepta = args.hepta.resolve(strict=True)
    args.runtime = args.runtime.resolve(strict=True)
    captured = {}
    for path, expected in PINNED.items():
        raw = (args.hepta / path).read_bytes()
        require(pin(raw)['sha256'] == expected, 'producer input changed: ' + path)
        captured[str(args.hepta / path)] = raw
    raw = (args.runtime / 'src/mcp/hia_tool_catalog.json').read_bytes()
    original = (args.runtime / 'src/mcp/hia_contract.rs').read_bytes()
    require(pin(raw)['sha256'] == CATALOG and pin(original)['sha256'] == CONTRACT, 'current Runtime contract differs')
    catalog = json.loads(raw)
    require(len(catalog['tools']) == 11, 'tool domain differs')
    for tool in catalog['tools']:
        verify_input_numeric_domain(tool['inputSchema'])
    sys.path.insert(0, str(args.hepta))
    path = args.hepta / 'tools/generate_hia_agent_schema.py'
    spec = importlib.util.spec_from_file_location('runtime_current_schema_base_author', path)
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    args.output.mkdir(parents=True, exist_ok=False)
    members = {}
    for profile in ('input_io', 'input_control', 'response', 'emit', 'verify_base', 'verify_typed', 'verify_legacy'):
        program, pseudo = runtime_program(author, raw, profile)
        text = render_assembly(program).encode()
        require(assemble_program(text).as_dict() == program, 'source roundtrip differs')
        name = 'runtime_current_schema_' + profile + '_v1'
        (args.output / (name + '.hepta')).write_bytes(text)
        (args.output / (name + '.pseudo')).write_text(pseudo)
        functions = program['functions']
        members[profile] = dict(source=pin(text), pseudo=pin(pseudo.encode()),
            functions=len(functions), blocks=sum(len(f['blocks']) for f in functions),
            operations=sum(len(b['ops']) for f in functions for b in f['blocks']))
        print(json.dumps({'profile': profile, **members[profile]}), flush=True)
        require(members[profile]['functions'] <= 128 and members[profile]['blocks'] <= 1536
                and members[profile]['operations'] <= 8192, 'existing compiler module budget exceeded')
        require(all(len(f['blocks']) <= 256 and all(len(b['params']) <= 16 for b in f['blocks']) for f in functions),
                'existing compiler function/block budget exceeded')
    for path, before in captured.items():
        require(Path(path).read_bytes() == before, 'producer changed during authoring')
    report = dict(schema='hepta.runtime.current-tool-schema.author.v1', author=pin(Path(__file__).read_bytes()),
        catalog=pin(raw), original_contract=pin(original), members=members,
        direct_producer_inputs={path: pin(data) for path, data in captured.items()},
        roles={tool['name']: i + 1 for i, tool in enumerate(catalog['tools'])},
        verify_factorization='base AND conditional then AND conditional else; exact sole result.allOf factor retained',
        semantics=['Rust strict-end ASCII patterns', 'u64 decimal bound', 'selected then/else clauses',
                   'current eleven input/output schemas', 'input canonical serialized bound 524288'],
        private_domain='strict scalar UTF-8 JSON with decoded duplicate keys rejected; fixed catalog',
        original_error_text_qualified=False, original_json_deserializer_complete=False,
        complete_transitive_dependency_seal=False, native_executed=False, public_route_registered=False,
        production_qualified=False, old_stack_removal_qualified=False)
    (args.output / 'AUTHOR.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
