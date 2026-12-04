#!/usr/bin/env python3
"""Derive fingerprint FileIO/BufferedReader state from exact retained HIA."""
import argparse
import ast
import copy
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PSEUDO = ROOT / 'runtime-native-health/qualification/file_info_at/v1/final/source/baseline/binary_read_body.pseudo'
SOURCE = ROOT / 'runtime-native-health/runtime_support/binary_write/source/parent/dependency/native/binary_read_body.hepta'
COMPOSITION = ROOT / 'runtime-native-health/native/binary_read_body_composition.json'

def function(text, name):
    node = next(node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef) and node.name == name)
    return ast.get_source_segment(text, node) + '\n'

def exact(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)

def expand(text, constants):
    class Macro(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and isinstance(constants.get(node.id), str):
                return ast.copy_location(ast.parse(constants[node.id], mode='eval').body, node)
            return node
    return ast.unparse(Macro().visit(ast.parse(text))) + '\n'

def literal(name, raw):
    result = 'def ' + name + '(w:mutbuf,at:u64) -> u64:\n'
    count = len(raw) // 8 * 8
    for at in range(0, count, 8):
        result += f'    put(w,at+{at},{int.from_bytes(raw[at:at+8], "little")})\n'
    for at in range(count, len(raw)):
        result += f'    store(w,at+{at},{raw[at]})\n'
    return result + f'    return at+{len(raw)}\n'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location('fingerprint_source_support', ROOT / 'runtime-binary-upload-metadata-draft/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    class ReaderBuilder(api[0]):
        def expr(self, node):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'copy_within':
                values = [self.expr(value) for value in node.args]
                assert len(values) == 4 and values[0][1] == 'mutbuf'
                return self.op('buffer.move_within', [values[0], *(self.cast(value, 'usize') for value in values[1:])])
            return super().expr(node)
    api = (ReaderBuilder, *api[1:])
    comp = json.loads(COMPOSITION.read_bytes())
    source = SOURCE.read_bytes()
    before = api[3](source).as_dict()
    base = PSEUDO.read_text()
    selected = ['os_fail', 'open_source', 'read_source', 'encode_result', 'finish']
    old = {name: function(base, name) for name in selected}
    selected.append('error_4')
    old['error_4'] = literal('error_4', b'embedded null byte')
    # The retained borrowed-parent source includes the earlier exact orphan
    # transfer correction, which is newer than the baseline pseudo snapshot.
    prefix, tail = old['open_source'].split('    if phase==25:\n', 1)
    middle, suffix = tail.split('    if phase==26:\n', 1)
    middle = exact(middle, '            return os_fail(w,0-result,0)\n',
                   '            os_fail(w,0-result,0)\n            put(w,8,34)\n            return NEXT\n')
    old['open_source'] = prefix + '    if phase==25:\n' + middle + '    if phase==26:\n' + suffix
    prefix, final = old['open_source'].rsplit('    return INVALID\n', 1)
    assert final == ''
    old['open_source'] = prefix + '''    if phase==34:
        return request(w,o,35,1,4,get(w,96),0,0,0,0)
    if phase==35:
        if result!=0 or get(w,48)!=0:
            return INVALID
        put(w,96,MAXIMUM)
        put(w,8,90)
        return NEXT
    return INVALID
'''
    constants = dict(comp['constants'])
    numeric = {key: value for key, value in constants.items() if not isinstance(value, str)}
    reproduced, _, _ = support.compile_delta(api, source, comp['aliases'], expand('\n'.join(old.values()), constants), numeric, before['module'])
    if reproduced != source:
        (args.output / 'unmodified-reproduction.hepta').write_bytes(reproduced)
        actual = api[3](reproduced).as_dict()
        differing = []
        for left, right in zip(before['functions'], actual['functions'], strict=True):
            if left != right:
                differing.append({'name': left['name'], 'old_blocks': len(left['blocks']), 'new_blocks': len(right['blocks'])})
        (args.output / 'unmodified-reproduction-difference.json').write_bytes(support.ENCODE(differing))
        print(json.dumps(differing), flush=True)
    assert reproduced == source, 'Unmodified author functions do not reproduce full retained source'
    changed = dict(old)
    changed['error_4'] = literal('error_4', b'open: embedded null character in path')
    changed['os_fail'] = exact(changed['os_fail'], '    put(w,216,0)\n', '    put(w,FP_RAWERR,0)\n    put(w,216,0)\n')
    changed['open_source'] = exact(changed['open_source'], '    if phase==28:\n        return request',
        '    if phase==28:\n        if get(w,56)==2 and get(w,FP_INIT)==0:\n            put(w,8,100)\n            return NEXT\n        return request')
    changed['read_source'] = exact(changed['read_source'],
        '    if phase==42:\n        return request(w,o,43,1,11,get(w,96),1048576-get(w,192),0,0,0)\n',
        '    if phase==42:\n        return fp_read_start(o,w)\n')
    changed['encode_result'] = exact(changed['encode_result'],
        '        if get(w,56)==2:\n            put(w,8,50)\n',
        '        if get(w,56)==2:\n            if get(w,FP_SCRATCH)!=1:\n                return INVALID\n            return request(w,o,130,1,23,get(w,FP_FD),0,0,0,0)\n')
    changed['finish'] = exact(changed['finish'], '    result=get(w,40)\n',
        '    result=get(w,40)\n    if phase>=100:\n        return fp_flow(o,w)\n')
    changed['finish'] = exact(changed['finish'], '        if get(w,112)!=MAXIMUM:\n',
        '        if get(w,FP_SCRATCH)!=0:\n            return request(w,o,131,1,23,get(w,FP_FD),0,0,0,0)\n        if get(w,112)!=MAXIMUM:\n')
    changed['finish'] = exact(changed['finish'], '    if phase==97:\n',
        '    if phase==97:\n        if get(w,FP_RAWERR)!=0:\n            put(w,232,fp_error_message(w,RESULT,get(w,FP_RAWERR))-RESULT)\n            put(w,8,99)\n            return NEXT\n')
    changed['finish'] = exact(changed['finish'], '        put(o,0,RESPONSE)\n',
        '        if get(w,FP_RAWERR)!=0:\n            put(o,0,RAW_ERROR)\n            put(o,8,1)\n            put(o,24,1)\n            put(o,56,size)\n            copy_out(w,o,RESULT,64,size)\n            return 64\n        put(o,0,RESPONSE)\n')
    extras = (HERE / 'fingerprint_io.pseudo').read_text()
    extras += '\n' + literal('fp_memory_literal', b'MemoryError: ')
    extras += '\n' + literal('fp_type_literal', b'TypeError: object supporting the buffer API required')
    extras += '\n' + literal('fp_directory_literal', b'IsADirectoryError: [Errno 21] Is a directory: ')
    constants.update(FP_INIT=512, FP_BLOCK=520, FP_ISATTY=528, FP_SCRATCH=536,
                     FP_POS=544, FP_END=552, FP_REQUEST=560, FP_ORPHANERR=576,
                     FP_RAWERR=592, FP_FD=632, RAW_ERROR=int.from_bytes(b'HBURR001', 'little'))
    numeric = {key: value for key, value in constants.items() if not isinstance(value, str)}
    pseudo = '\n'.join(changed.values()) + '\n' + extras
    expanded = expand(pseudo, constants)
    raw, names, proof = support.compile_delta(api, source, comp['aliases'], expanded, numeric, 'runtime_upload_fingerprint_314_v1')
    proof.update(schema='hepta.runtime.upload-fingerprint-cpython314-delta.v1',
        base_source={'path': str(SOURCE), **support.identity(source)},
        base_composition={'path': str(COMPOSITION), **support.identity(COMPOSITION.read_bytes())},
        exact_unmodified_author_reproduction=True, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()), expanded_pseudo=support.identity(expanded.encode()),
        names=names, constants=constants, changed_aliases=selected,
        application_scope='fingerprint mode 2, both borrowed and ordinary parent paths',
        other_read_modes_io_profile_qualified=False, original_sources_modified=False,
        official_sources={name: support.identity((HERE / 'cpython' / name).read_bytes())
                          for name in ['_iomodule.c', 'fileio.c', 'bufferedio.c']},
        native_executed=False, actual_target_profile_qualified=False, public_route_qualified=False)
    (args.output / 'fingerprint.hepta').write_bytes(raw)
    (args.output / 'composition.json').write_bytes(support.ENCODE(proof))
    (args.output / 'delta.pseudo').write_text(pseudo)
    (args.output / 'expanded.pseudo').write_text(expanded)
    print(json.dumps({key: proof[key] for key in ['source', 'functions', 'blocks', 'operations', 'generated_functions']}), flush=True)

if __name__ == '__main__':
    main()
