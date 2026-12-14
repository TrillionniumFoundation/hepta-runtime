#!/usr/bin/env python3
"""Extend only the HIA audit operation admission and event bytes."""
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASE = ROOT / 'runtime-native-health'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def function(text, name):
    node = next(node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef) and node.name == name)
    return ast.get_source_segment(text, node) + '\n'


def exact(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


def literal(name, raw):
    return '\n'.join([f'def {name}(o:mutbuf,at:u64) -> u64:'] +
        [f'    store(o,at+{index},{byte})' for index, byte in enumerate(raw)] +
        [f'    return at+{len(raw)}']) + '\n'


def operation_helper():
    lines = ['def operation_admitted(s:readbuf,at:u64,n:u64) -> u64:']
    for text in ('write', 'upload_chunk', 'upload_commit', 'upload_abort'):
        raw = text.encode()
        lines += [f'    if n=={len(raw)}:',
                  '        if ' + ' and '.join(f'byte(s,at+{index})=={byte}' for index, byte in enumerate(raw)) + ':',
                  '            return 1']
    return '\n'.join(lines + ['    return 0']) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    support = load('upload_audit_source_support', BASE / 'authoring/public_publication_v1/source_support.py')
    event_author = load('upload_audit_original_literals', BASE / 'authoring/jobs_audit_event/author.py')
    api = support.tools(args.hepta)
    fixed = sum(map(len, event_author.LITERALS.values())) + 3
    constants = dict(OWNER=support.WORD('HJAUW001'), APPEND_REQUEST=support.WORD('HBAUQ001'),
        REQUEST=support.WORD('HJAERQ01'), MESSAGE=support.WORD('HRCFGM01'),
        INVALID=0xffffffff, SHORT=0xfffffffe, FAULT=0xfffffff9, AGAIN=0xffffffed,
        GROW_WORK=0xffffffef, FIXED_BYTES=fixed, TIME=544)
    helper = operation_helper() + '\n' + literal('literal_operation_begin', b'","outcome":{"op":"')
    helper += '\n' + literal('literal_subject_begin', b'"},"subject":"')
    results = []
    expected = {
        'append': 'd5a1cb99c2c19d46dbee802e6b4a7936a45dc49678dd0c2ae3ee118a1468fad0',
        'event': '3a2f3a78a8a587d525b9df586cb8460a157b7f3b99312e67d56978ea8a8e1cf6',
    }
    for kind in ('append', 'event'):
        source_path = BASE / f'native/jobs_audit_{kind}.hepta'
        composition_path = BASE / f'native/jobs_audit_{kind}_composition.json'
        pseudo_path = BASE / f'authoring/jobs_audit_event/{kind}.pseudo'
        source = source_path.read_bytes()
        assert hashlib.sha256(source).hexdigest() == expected[kind]
        composition = json.loads(composition_path.read_bytes())
        original_pseudo = pseudo_path.read_text()
        selected = ('append_admitted', 'begin_request', 'build_event') if kind == 'append' else ('event', 'admitted', 'event_extent')
        original = {name: function(original_pseudo, name) for name in selected}
        document = api[3](source).as_dict()
        reproduced, _, _ = support.compile_delta(api, source, composition['names'],
            '\n'.join(original.values()), constants, document['module'])
        assert reproduced == source, (kind, 'unchanged author reproduction differs')
        changed = dict(original)
        if kind == 'append':
            changed['append_admitted'] = exact(changed['append_admitted'],
                '    if c>n or n-c!=5 or read64(s,40)!=5:\n',
                '    if c>n or n-c!=read64(s,40):\n')
            changed['append_admitted'] = exact(changed['append_admitted'],
                '    if byte(s,at)!=119 or byte(s,at+1)!=114 or byte(s,at+2)!=105 or byte(s,at+3)!=116 or byte(s,at+4)!=101:\n',
                '    if operation_admitted(s,at,read64(s,40))==0:\n')
            changed['begin_request'] = exact(changed['begin_request'],
                'payload=FIXED_BYTES+20+', 'payload=FIXED_BYTES-5+read64(s,40)+20+')
            changed['build_event'] = exact(changed['build_event'], '    at=literal_outcome(w,at)\n',
                '    at=literal_operation_begin(w,at)\n'
                '    at=escaped(s,w,start+read64(s,24)+read64(s,32),read64(s,40),at)\n'
                '    at=literal_subject_begin(w,at)\n')
        else:
            changed['admitted'] = exact(changed['admitted'], '    if c != rest or c != 5:\n',
                '    if c != rest:\n')
            changed['admitted'] = exact(changed['admitted'],
                '    if byte(s,at) != 119 or byte(s,at+1) != 114 or byte(s,at+2) != 105 or byte(s,at+3) != 116 or byte(s,at+4) != 101:\n',
                '    if operation_admitted(s,at,c) == 0:\n')
            changed['event_extent'] = exact(changed['event_extent'], '32+FIXED_BYTES+',
                '32+FIXED_BYTES-5+read64(s,40)+')
            changed['event'] = exact(changed['event'], '    at = literal_outcome(o,at)\n',
                '    at = literal_operation_begin(o,at)\n'
                '    at = escaped(s,o,64+read64(s,24)+read64(s,32),read64(s,40),at)\n'
                '    at = literal_subject_begin(o,at)\n')
        delta = '\n'.join(changed.values()) + '\n' + helper
        raw, names, proof = support.compile_delta(api, source, composition['names'], delta, constants,
                                                 'runtime_jobs_audit_' + kind + '_upload_v1')
        proof.update(schema='hepta.runtime.upload-audit.delta.v1', kind=kind,
            base_source={'path': str(source_path), **support.identity(source)},
            base_composition={'path': str(composition_path), **support.identity(composition_path.read_bytes())},
            exact_unmodified_author_reproduction=True, names=names, constants=constants,
            changed_aliases=list(selected), admitted_operations=['write', 'upload_chunk', 'upload_commit', 'upload_abort'],
            actual_execution_qualified=False, public_route_qualified=False,
            all_existing_effects_namespace_cleanup_and_resource_owners_unchanged=True,
            author=support.identity(Path(__file__).read_bytes()), delta=support.identity(delta.encode()))
        folder = args.output / kind
        folder.mkdir()
        (folder / f'jobs_audit_{kind}.hepta').write_bytes(raw)
        (folder / 'composition.json').write_bytes(support.ENCODE(proof))
        (folder / 'delta.pseudo').write_text(delta)
        (folder / 'baseline.hepta').write_bytes(source)
        (folder / 'baseline_composition.json').write_bytes(composition_path.read_bytes())
        (folder / 'baseline.pseudo').write_text(original_pseudo)
        results.append({key: proof[key] for key in ('kind', 'source', 'functions', 'blocks', 'operations')})
    print(json.dumps(results, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
