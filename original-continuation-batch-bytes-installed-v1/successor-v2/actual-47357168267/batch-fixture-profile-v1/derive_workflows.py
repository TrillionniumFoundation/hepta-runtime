"""Add only the explicit batch profile at the three original phases."""
import ast
import difflib
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).absolute().parent
DERIVATION = '.github/scripts/hia_native_collector_workflow.py'
CI = '.github/scripts/hia_current_native_ci.py'
CALLER = '.github/workflows/hia-current-native-integration.yml'
WORKFLOWS = {
    'runtime': '.github/workflows/hia-current-native-original-runtime.yml',
    'shard': '.github/workflows/hia-current-native-original-shard.yml',
}
EXPECTED = {
    DERIVATION: '4412176f12896cd4278b3f47b6d0de5d556560c9',
    CI: '728062d6a0035f2e3e84d26121bf476c52266f19',
    CALLER: '703c9d0be55f7989f825daf5277def2dfa0ccd72',
    WORKFLOWS['runtime']: '2f52c54773ba0b49314348b6d21e370c19fd2dca',
    WORKFLOWS['shard']: '1eb4db2c6c59969fa4442ab027971e46c760057b',
}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def module(raw, name):
    ns = {'__name__': name}
    exec(compile(raw, name, 'exec', dont_inherit=True), ns)
    return ns


def derive():
    before = {name: (ROOT / 'before' / name).read_bytes() for name in EXPECTED}
    assert all(pin(raw)['git_blob'] == EXPECTED[name] for name, raw in before.items())
    selection = '            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n'
    selected = ('            --batch-fixture-profile hepta.runtime.batch-fixture-copy.v1 \\\n' + selection)
    counts = {'runtime': 2, 'shard': 1}
    block = (
        '# This profile only selects the two copied batch fixtures. Prepare and\n'
        '# nonbatch phases retain their original output and create no fixture files.\n'
        'BATCH_FIXTURE_CHANGES = {\n'
        + ''.join('    ' + repr(kind) + ': ((' + repr(selection) + ', ' + repr(selected)
                  + ', ' + str(counts[kind]) + '),),\n' for kind in WORKFLOWS)
        + '}\n'
        'for _kind, _changes in BATCH_FIXTURE_CHANGES.items():\n'
        '    CHANGES[_kind] += _changes\n\n\n'
    )
    anchor = '# The regular pipeline selects the already reviewed materializer explicitly.\n'
    assert before[DERIVATION].decode().count(anchor) == 1
    after = {DERIVATION: before[DERIVATION].replace(anchor.encode(), (block + anchor).encode())}
    edits = {DERIVATION: [{'before': anchor, 'after': block + anchor, 'count': 1}]}
    for kind, name in WORKFLOWS.items():
        assert before[name].count(selection.encode()) == counts[kind]
        after[name] = before[name].replace(selection.encode(), selected.encode())
        edits[name] = [{'before': selection, 'after': selected, 'count': counts[kind]}]
    old_sha, new_sha = pin(before[DERIVATION])['sha256'], pin(after[DERIVATION])['sha256']
    old = 'TRANSPORT_DERIVATION_SHA256 = ' + repr(old_sha)
    new = 'TRANSPORT_DERIVATION_SHA256 = ' + repr(new_sha)
    assert before[CI].decode().count(old) == 1
    after[CI] = before[CI].replace(old.encode(), new.encode())
    edits[CI] = [{'before': old, 'after': new, 'count': 1}]
    trigger = "      - '.github/scripts/hia_native_view_fixture_profile.py'\n"
    triggered = trigger + "      - '.github/scripts/hia_native_batch_fixture_copy_profile.py'\n"
    assert before[CALLER].count(trigger.encode()) == 1
    after[CALLER] = before[CALLER].replace(trigger.encode(), triggered.encode())
    edits[CALLER] = [{'before': trigger, 'after': triggered, 'count': 1}]
    old_module = module(before[DERIVATION], 'before_derivation')
    new_module = module(after[DERIVATION], 'after_derivation')
    inverses = {}
    for kind, name in WORKFLOWS.items():
        frozen = old_module['transform'](kind, before[name], inverse=True)
        assert new_module['transform'](kind, after[name], inverse=True) == frozen
        assert old_module['transform'](kind, frozen) == before[name]
        assert new_module['transform'](kind, frozen) == after[name]
        inverses[name] = {'complete_original': pin(frozen),
                          'original_base_sha256': old_module['BASE_SHA256'][kind],
                          'full_original_inverse_equal': True,
                          'complete_forward_equal': True}
    for name, raw in after.items():
        reverse = raw.decode()
        for item in reversed(edits[name]):
            assert reverse.count(item['after']) == item['count']
            reverse = reverse.replace(item['after'], item['before'])
        assert reverse.encode() == before[name]
        p = ROOT / 'after' / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)
        (ROOT / (Path(name).name + '.diff')).write_text(''.join(difflib.unified_diff(
            before[name].decode().splitlines(True), raw.decode().splitlines(True),
            fromfile='before/' + name, tofile='after/' + name)))
    # The reviewed normalizer and Owner are inputs, not new functional successors.
    prepare = (ROOT / 'after/.github/scripts/hia_native_prepare.py').read_bytes()
    assert pin(prepare)['git_blob'] == '921f73913d8682f033e16c64faf5b6943b3b0c65'
    tree = ast.parse(prepare)
    owner = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'Owner')
    methods = {n.name: pin(ast.get_source_segment(prepare.decode(), n).encode())
               for n in owner.body if isinstance(n, ast.FunctionDef)}
    assert len(methods) == 8
    functions = {n.name: pin(ast.get_source_segment(prepare.decode(), n).encode())
                 for n in tree.body if isinstance(n, ast.FunctionDef)}
    records = {name: {'before': pin(before[name]), 'after': pin(raw),
                      'edits': edits[name], 'full_inverse_equal': True}
               for name, raw in after.items()}
    report = {'schema': 'hepta.runtime.batch-fixture-workflow-successor.v1',
              'files': records, 'original_workflow_inverses': inverses,
              'prepare_whole_source_unchanged': pin(prepare),
              'owner_methods': methods, 'original_prepare_functions': functions,
              'prepare_functional_layer_required': False,
              'historical_workflow_map_rewritten': False,
              'native_entry_profiles_unchanged': True,
              'original_pipeline_argument_tails_unchanged': True,
              'original_budgets_unchanged': True,
              'native_or_rust_executed': False,
              'whole_pipeline_qualified': False}
    (ROOT / 'workflow-exact-successor.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'files': {n: r['after'] for n, r in records.items()},
                      'unchanged_prepare': pin(prepare), 'owner_methods': len(methods)}, sort_keys=True))


if __name__ == '__main__':
    derive()
