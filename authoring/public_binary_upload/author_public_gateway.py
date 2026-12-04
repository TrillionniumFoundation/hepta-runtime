#!/usr/bin/env python3
"""Add the original upload policy and exactly share equal HIA function graphs."""
import argparse
import ast
import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True


def function_key(function, targets):
    result = copy.deepcopy(function)
    result['name'] = 'f0'
    for block in result['blocks']:
        for op in block['ops']:
            if op['op'] == 'call':
                op['attrs']['function'] = targets[op['attrs']['function']]
    return json.dumps(result, sort_keys=True, separators=(',', ':'))


def quotient(api, support, documents):
    """Share only whole functions with identical instructions and call graphs.

    Refinement includes every instruction, operand, type, control edge and call
    target.  A per-origin expansion checks each original call before restoring
    its original index; the complete original assembly must then be identical.
    """
    originals = {}
    functions = []
    maps = []
    for name, raw in documents:
        document = api[3](raw).as_dict()
        mapping = {f['name']: 'f' + str(len(functions) + i)
                   for i, f in enumerate(document['functions'])}
        shifted = []
        for function in document['functions']:
            value = copy.deepcopy(function)
            value['name'] = mapping[function['name']]
            for block in value['blocks']:
                for op in block['ops']:
                    if op['op'] == 'call':
                        op['attrs']['function'] = mapping[op['attrs']['function']]
            shifted.append(value)
        functions.extend(shifted)
        originals[name] = (raw, document)
        maps.append((name, mapping))

    colors = {f['name']: 0 for f in functions}
    for iteration in range(len(functions) + 1):
        classes = {}
        next_colors = {}
        for function in functions:
            key = function_key(function, colors)
            classes.setdefault(key, len(classes))
            next_colors[function['name']] = classes[key]
        if colors == next_colors:
            break
        colors = next_colors
    else:
        raise ValueError('whole function graph refinement did not settle')

    mapping = {name: 'f' + str(color + 1) for name, color in colors.items()}
    selected = {}
    for function in functions:
        key = mapping[function['name']]
        rewritten = copy.deepcopy(function)
        rewritten['name'] = key
        for block in rewritten['blocks']:
            for op in block['ops']:
                if op['op'] == 'call':
                    op['attrs']['function'] = mapping[op['attrs']['function']]
        if key in selected:
            support.require(selected[key] == rewritten,
                            'shared function has a different instruction or call')
        else:
            selected[key] = rewritten

    proofs = {}
    entry_names = {}
    for name, original_map in maps:
        raw, original = originals[name]
        destinations = {old: mapping[shifted] for old, shifted in original_map.items()}
        entry_names[name] = destinations['f0']
        expanded = copy.deepcopy(original)
        expanded['functions'] = []
        rows = {}
        for function in original['functions']:
            restored = copy.deepcopy(selected[destinations[function['name']]])
            restored['name'] = function['name']
            calls = []
            support.require(len(restored['blocks']) == len(function['blocks']), 'block count differs')
            for new_block, old_block in zip(restored['blocks'], function['blocks'], strict=True):
                support.require(len(new_block['ops']) == len(old_block['ops']), 'instruction count differs')
                for ordinal, (new_op, old_op) in enumerate(zip(new_block['ops'], old_block['ops'], strict=True)):
                    if old_op['op'] == 'call':
                        old_target = old_op['attrs']['function']
                        support.require(new_op['op'] == 'call' and
                                        new_op['attrs']['function'] == destinations[old_target],
                                        'shared call does not target the original function class')
                        calls.append([old_block['id'], ordinal, old_target, destinations[old_target]])
                        new_op['attrs']['function'] = old_target
            support.require(restored == function, 'complete source function inverse differs')
            expanded['functions'].append(restored)
            rows[function['name']] = {'destination': destinations[function['name']],
                                      'ast_sha256': support.SHA(support.CANON(function)),
                                      'call_edges': calls}
        support.require(api[4](expanded).encode() == raw, 'whole original source inverse differs')
        proofs[name] = {'source': support.identity(raw), 'functions': rows,
                        'whole_source_inverse': True, 'every_call_target_checked': True}
    stub = b'hia-asm.v1 hepta.hia.program.v8 runtime_public_upload_io_gateway\nfn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)\nblock b0(v0:readbuf,v1:mutbuf,v2:mutbuf)\n  v3:u32 = const() {"value":4294967295}\n  ret(v3)\nend\n'
    document = api[3](stub).as_dict()
    document['functions'] += [selected['f' + str(i + 1)] for i in range(len(selected))]
    return document, entry_names, proofs, iteration


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    sys.path.insert(0, str(root / 'authoring/public_publication_v1'))
    import source_support as support
    sys.path.insert(0, str(root / 'authoring/public_binary_write'))
    from author_gateway import WriteReadProjection
    api = support.tools(args.hepta.resolve(strict=True))
    baseline = (root / 'native/public_binary_write_gateway.hepta').read_bytes()
    old_composition = json.loads((root / 'native/public_binary_write_gateway_composition.json').read_bytes())
    renamed, changes = support.renamed(api, baseline,
        {'HBWWQ002': 'HBUWQ002', 'HBWWQ003': 'HBUWQ003'}, 'runtime_public_upload_gateway')
    text = (root / 'authoring/public_binary_write/gateway_write.pseudo').read_text()
    edits = [
        ('get(w,at+16)!=3', 'get(w,at+16)!=4'),
        ('get(w,at+32)!=3 or get(w,at+40)!=1',
         'get(w,at+32)!=3+get(w,region(w,2)+24) or get(w,at+40)!=1'),
        ('put(w,at+16,3)', 'put(w,at+16,4)'),
        ('return child(w,12,size+24,phase)', 'return child(w,13,size+24,phase)'),
        ('        if root>MAXIMUM-69 or host>MAXIMUM-69-root or path>MAXIMUM-69-root-host:\n',
         '        action=get(w,region(w,2)+24)\n'
         '        if action<1 or action>3:\n            return INVALID\n'
         '        tag_size=choose(action==2,13,12)\n        header=64+tag_size\n'
         '        if root>MAXIMUM-header or host>MAXIMUM-header-root or path>MAXIMUM-header-root-host:\n'),
        ('        size=69+root+host+path\n', '        size=header+root+host+path\n'),
        ('        put(w,at+40,5)\n', '        put(w,at+40,tag_size)\n'),
        ('        store(w,end,119)\n        store(w,end+1,114)\n        store(w,end+2,105)\n        store(w,end+3,116)\n        store(w,end+4,101)\n',
         '        upload_audit_tag(w,end,action)\n')]
    modified = text
    for before, after in edits:
        support.require(modified.count(before) == (3 if before == 'get(w,at+16)!=3' else 1),
                        'original upload projection anchor differs: ' + before)
        modified = modified.replace(before, after)
    inverse = modified
    for before, after in reversed(edits):
        support.require(after in inverse, 'projection inverse anchor absent')
        inverse = inverse.replace(after, before)
    support.require(inverse == text, 'whole write pseudo inverse differs')

    functions = ast.parse(modified).body
    changed = {'after_params', 'after_fence', 'after_current', 'prepare_typed_write', 'prepare_write_access'}
    selected = [f for f in functions if f.name in changed]
    support.require(len(selected) == len(changed), 'missing original policy function')
    read_prepare = next(f for f in ast.parse((root / 'authoring/public_read/gateway.pseudo').read_text()).body
                        if f.name == 'prepare')
    projected = WriteReadProjection().visit(copy.deepcopy(read_prepare))
    count = 0
    for node in projected.body:
        if not isinstance(node, ast.If):
            continue
        if ast.dump(node.test) == ast.dump(ast.parse('phase == 1', mode='eval').body):
            node.body = ast.parse('return prepare_typed_write(s,o,w,phase)').body
            count += 1
        if ast.dump(node.test) == ast.dump(ast.parse('phase == 5', mode='eval').body):
            node.body = ast.parse('return prepare_write_access(s,o,w,phase)').body
            count += 1
    support.require(count == 2, 'original write preparation projection differs')
    prepare_before = ast.unparse(ast.fix_missing_locations(projected))
    anchor = 'put(w, at + 8, 4)'
    support.require(prepare_before.count(anchor) == 1, 'fixed SSH helper kind anchor differs')
    prepare_after = prepare_before.replace(anchor, 'put(w, at + 8, 5)')
    selected += ast.parse(prepare_after).body
    tag = '''def upload_audit_tag(w:mutbuf,at:u64,action:u64) -> u64:
    store(w,at,117)
    store(w,at+1,112)
    store(w,at+2,108)
    store(w,at+3,111)
    store(w,at+4,97)
    store(w,at+5,100)
    store(w,at+6,95)
    if action==1:
        store(w,at+7,99)
        store(w,at+8,104)
        store(w,at+9,117)
        store(w,at+10,110)
        store(w,at+11,107)
    elif action==2:
        store(w,at+7,99)
        store(w,at+8,111)
        store(w,at+9,109)
        store(w,at+10,109)
        store(w,at+11,105)
        store(w,at+12,116)
    else:
        store(w,at+7,97)
        store(w,at+8,98)
        store(w,at+9,111)
        store(w,at+10,114)
        store(w,at+11,116)
    return 0
'''
    pseudo = ast.unparse(ast.fix_missing_locations(ast.Module(body=selected, type_ignores=[]))) + '\n' + tag
    constants = {'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1,
        **{name: support.WORD(value) for name, value in {
            'PARAMS_REQUEST': 'HBPRQ001', 'PARAMS_RESULT': 'HBPRR001',
            'PLAN_REQUEST': 'HBPLQ001', 'PLAN_RESULT': 'HBPLR001', 'MESSAGE': 'HRCFGM01',
            'CONFIG_REQUEST': 'HRCFGQ01', 'SSH_REQUEST': 'HRSSQ001', 'CAPTURE_RESULT': 'HRSCAP01',
            'DIAGNOSTIC_REQUEST': 'HSJERQ01', 'DIAGNOSTIC_RESULT': 'HSJERR01',
            'VALUE_RESULT': 'HJSVR002', 'TRANSPORT_REQUEST': 'HRTRQ001',
            'TRANSPORT_RESULT': 'HRTRR001', 'AUDIT_REQUEST': 'HBAUQ001'}.items()}}
    upload, aliases, proof = support.compile_delta(api, renamed, old_composition['aliases'],
        pseudo, constants, 'runtime_public_upload_gateway')
    proof.update(schema='hepta.runtime.public-upload-gateway.author.v1', aliases=aliases,
        baseline=support.identity(baseline), private_magic_changes=changes,
        pseudo_projection_edits=edits, complete_original_pseudo_inverse=True,
        original_write_source=(root / 'native/public_binary_write_gateway_composition.json').as_posix(),
        child_slots=[71,72,70,11,74,77,10,81,75,76,46,82,69,94],
        audit_success_required_before_ssh=True, fixed_helper_kind=5, typed_kind=4,
        audit_tags=['upload_chunk','upload_commit','upload_abort'],
        original_async_lifetime_slots=[73,74], public_route_qualified=False)
    original_io = (root / 'native/public_io_gateway.hepta').read_bytes()
    combined, entries, inverse_proofs, rounds = quotient(api, support,
        [('retained_io', original_io), ('upload', upload)])
    # Load is shared only after its entire function and call graph were checked.
    load_original = json.loads((root / 'native/public_io_gateway_composition.json').read_bytes())['aliases']['load']
    names = {'entry': 'f0', 'original_entry': entries['retained_io'], 'upload_entry': entries['upload'],
             'load': inverse_proofs['retained_io']['functions'][load_original]['destination']}
    wrapper = '''def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s)>=8:
        magic=load(s,0)
        if magic==UPLOAD_REQUEST or magic==UPLOAD_REQUEST_SECOND:
            return upload_entry(s,o,w)
    return original_entry(s,o,w)
'''
    raw, names, shared = support.compile_delta(api, api[4](combined).encode(), names, wrapper,
        {'UPLOAD_REQUEST': support.WORD('HBUWQ002'), 'UPLOAD_REQUEST_SECOND': support.WORD('HBUWQ003')},
        combined['module'])
    shared.update(schema='hepta.runtime.public-upload-gateway.exact-function-sharing.v1', aliases=names,
        original_graph_inverses=inverse_proofs, refinement_rounds=rounds,
        equality='complete function AST, all operands and control edges, every recursively resolved call target',
        shared_global_slot=73, shared_async_ssh_slot=74,
        original_async_detach_restore_retire_unchanged=True, public_route_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    for filename, data in {
        'public_upload_gateway.hepta': upload,
        'public_upload_gateway_composition.json': support.ENCODE(proof),
        'public_upload_gateway.pseudo': pseudo.encode(),
        'public_upload_io_gateway.hepta': raw,
        'public_upload_io_gateway_composition.json': support.ENCODE(shared),
        'author.py': Path(__file__).read_bytes(),
    }.items():
        (args.output / filename).write_bytes(data)
    print(json.dumps({'upload': {k:proof[k] for k in ('source','functions','blocks','operations')},
                      'shared': {k:shared[k] for k in ('source','functions','blocks','operations')},
                      'refinement_rounds': rounds}, sort_keys=True))


if __name__ == '__main__':
    main()
