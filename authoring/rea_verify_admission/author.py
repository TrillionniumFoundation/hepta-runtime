"""Reproduce explicitly derived public271 observers from complete originals.

Only generation admission and report namespaces differ. Historical files are
never edited, and a successful reproduction does not execute a native gate.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import os
import stat

HERE = Path(__file__).resolve().parent
RECIPE_BYTES = 67535
RECIPE_SHA256 = '12d7452378cfe0f47f77cb2c5d5166c0bc2d8f78bac922db7504ccc1873d50f1'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def read(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and '..' not in relative.parts and relative.as_posix() == name,
            'non-canonical observer source path')
    path = root / relative
    for item in [path, *path.parents]:
        if item == root.parent:
            break
        require(not item.is_symlink(), 'observer source symlink: ' + name)
    st = path.stat()
    require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o644,
            'observer source must be a regular 0644 file: ' + name)
    return path.read_bytes()


def normalized(text, edits, side):
    for row in edits:
        value = row[side]
        require(text.count(value) == 1, 'normalization edit is not unique')
        if row['role'] == 'generation_admission':
            indent = value[:len(value) - len(value.lstrip(' '))]
            text = text.replace(value, indent + 'pass\n', 1)
        else:
            require(row['role'] == 'report_namespace', 'unknown observer edit role')
            text = text.replace(value, row['before'], 1)
    return ast.dump(ast.parse(text), include_attributes=False)


def produce(source, *, compare=False):
    raw = read(HERE, 'RECIPE.json')
    require(len(raw) == RECIPE_BYTES and hashlib.sha256(raw).hexdigest() == RECIPE_SHA256,
            'fixed observer recipe identity differs')
    recipe = json.loads(raw)
    require(recipe['schema'] == 'hepta.runtime.public271.observer-author.v1'
            and recipe['original_gates_modified'] is False
            and recipe['business_bodies_changed'] is False
            and recipe['historical_pass_transferred'] is False,
            'observer generation or scope differs')
    outputs, originals, rows = {}, {}, []
    for row in recipe['files']:
        old = read(source, row['retained'])
        require(pin(old) == row['original_identity'], 'complete original observer differs: ' + row['original'])
        originals[row['retained']] = old
        text = old.decode('utf-8')
        for edit in row['edits']:
            require(edit['count'] == 1 and text.count(edit['before']) == 1,
                    'observer generation preimage differs')
            text = text.replace(edit['before'], edit['after'], 1)
        generated = (recipe['prefix'] + text).encode('utf-8')
        require(pin(generated) == row['generated_identity'], 'observer generation output differs')
        inverse = text
        for edit in reversed(row['edits']):
            require(inverse.count(edit['after']) == 1, 'observer inverse is ambiguous')
            inverse = inverse.replace(edit['after'], edit['before'], 1)
        require(inverse.encode('utf-8') == old, 'observer whole-byte inverse differs')
        before = normalized(old.decode('utf-8'), row['edits'], 'before')
        after = normalized(text, row['edits'], 'after')
        require(before == after, 'observer business AST changed outside declared admission')
        if compare:
            require(read(source, row['target']) == generated, 'installed derived observer differs: ' + row['target'])
        require(row['target'] not in outputs, 'duplicate observer output')
        outputs[row['target']] = generated
        rows.append(dict(original=row['original'], target=row['target'],
                         original_identity=row['original_identity'], generated_identity=row['generated_identity'],
                         business_ast_sha256=hashlib.sha256(before.encode()).hexdigest(),
                         entire_original_byte_inverse=True, business_ast_equal=True,
                         generation_admission_edits=sum(e['role'] == 'generation_admission' for e in row['edits']),
                         report_namespace_edits=sum(e['role'] == 'report_namespace' for e in row['edits'])))
    require(len(outputs) == 17, 'complete observer output domain differs')
    support_rows = []
    for row in recipe['support_files']:
        old = read(source, row['retained'])
        require(pin(old) == row['original_identity'], 'complete original admission or driver differs')
        originals[row['retained']] = old
        value = old.decode('utf-8')
        for edit in row['edits']:
            at, before, after = edit['offset'], edit['old'], edit['new']
            require(type(at) is int and at >= 0 and value[at:at + len(before)] == before,
                    'complete support source derivation differs')
            value = value[:at] + after + value[at + len(before):]
        generated = value.encode('utf-8')
        require(pin(generated) == row['generated_identity'], 'complete support source result differs')
        ast.parse(value)
        for edit in reversed(row['edits']):
            at, before, after = edit['offset'], edit['old'], edit['new']
            require(value[at:at + len(after)] == after, 'complete support source inverse differs')
            value = value[:at] + before + value[at + len(after):]
        require(value.encode('utf-8') == old, 'complete original support source bytes differ')
        if compare:
            require(read(source, row['target']) == generated, 'installed admission or driver differs')
        require(row['target'] not in outputs, 'duplicate support source target')
        outputs[row['target']] = generated
        support_rows.append(dict(original=row['original'], target=row['target'],
                                 original_identity=row['original_identity'],
                                 generated_identity=row['generated_identity'],
                                 complete_original_byte_inverse=True))
    require(len(support_rows) == 5 and len(outputs) == 22, 'complete new observer and support domain differs')
    for name, data in originals.items():
        require(read(source, name) == data, 'original observer changed during generation')
    require(read(HERE, 'RECIPE.json') == raw, 'observer recipe changed during generation')
    return outputs, dict(schema='hepta.runtime.public271.observer-reproduction.v2', status='PASS',
                         recipe=pin(raw), predecessor_commit=recipe['predecessor_commit'],
                         outputs=rows, support_outputs=support_rows, total_derived_observers=18,
                         complete_business_observers=17, current_native_restore_observers=1,
                         original_sources_unchanged=True, installed_outputs_compared=compare,
                         native_executed=False, historical_original_gate_executed=False,
                         historical_pass_transferred=False, original_business_deadlines_changed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--check-installed', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.absolute()
    require(not output.exists() and not output.is_relative_to(source),
            'observer output must be fresh and outside its source owner')
    outputs, report = produce(source, compare=args.check_installed)
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in outputs.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(raw)
        path.chmod(0o644)
    (output / 'REPRODUCTION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', generated_observers=len(outputs), native_executed=False,
                          historical_pass_transferred=False), sort_keys=True))


if __name__ == '__main__':
    main()
