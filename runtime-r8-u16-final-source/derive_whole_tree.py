from pathlib import Path
import ast
import copy
import gzip
import hashlib
import json

P = Path(__file__).parent
OLD = Path('/tmp/hia-r6-sparse-fix-a0c846c577cc-v1')
encode = lambda value: (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False) + '\n').encode()
pin = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(), git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())
author = (OLD / 'derive_r7_whole_identity.py').read_text()
node = next(n for n in ast.parse(author).body if isinstance(n, ast.FunctionDef) and n.name == 'git_tree')
exec(compile(ast.get_source_segment(author, node), 'original-git-tree-encoder', 'exec'))
old = json.loads(gzip.decompress((OLD / 'r7-complete-expected-source-inventory.json.gz').read_bytes()))
assert len(old) == 29896 and sum(row['bytes'] for row in old.values()) == 1185951116
assert hashlib.sha256(encode(old)).hexdigest() == '0cb4eba98d74c0434ef51e9a4daeb74be2e89fc0b0981f01d58530ace9e230ef'
old_tree, old_dirs = git_tree(old)
assert old_tree == '0990e794f31d498b961ec57f283923fbbed9caf1'
handoff = json.loads((P / 'r8v6-complete-product-source-handoff.json').read_text())
packet = json.loads((P / 'r8v6-complete-packet.json').read_text())
product = copy.deepcopy(old)
for row in handoff['files']:
    before = None if row['before'] is None else {k: v for k, v in row['before'].items() if k != 'text'}
    assert old.get(row['path']) == before
    raw = row['after']['text'].encode()
    value = {**pin(raw), 'mode': row['after']['mode']}
    assert value == {k: v for k, v in row['after'].items() if k != 'text'}
    product[row['path']] = value
source = copy.deepcopy(product)
for name, row in packet['derived'].items():
    raw = row['text'].encode()
    value = {**pin(raw), 'mode': row['mode']}
    assert value == {k: v for k, v in row.items() if k != 'text'}
    source[name] = value
new_tree, new_dirs = git_tree(source)
expected_tree = json.loads((P / 'r8v6-prepared-tree.json').read_text())['tree']
assert new_tree == expected_tree
assert len(source) == 29901
changed = {name: {'before': old.get(name), 'after': row} for name, row in source.items() if old.get(name) != row}
assert set(changed) == {row['path'] for row in handoff['files']} | {
    name for name, row in packet['derived'].items() if {k: v for k, v in row.items() if k != 'text'} != old[name]}
raw = encode(source)
compressed = gzip.compress(raw, mtime=0)
(P / 'r8v6-complete-expected-source-inventory.json.gz').write_bytes(compressed)
report = {'schema': 'hepta.runtime.r8-current-u16-source-control-tree.v6',
          'scope': 'Expected source bytes from the actual R7 canonical inventory plus eighteen complete product and six complete derived files; not a physical whole source readback or final Runtime freeze.',
          'base': {'commit': '564ed860ddb3cd8561ce3255b3bc26050bbf7a12', 'tree': old_tree,
                   'files': len(old), 'bytes': sum(row['bytes'] for row in old.values()),
                   'inventory_sha256': hashlib.sha256(encode(old)).hexdigest()},
          'prepared': {'tree': new_tree, 'files': len(source),
                       'bytes': sum(row['bytes'] for row in source.values()),
                       'inventory_sha256': hashlib.sha256(raw).hexdigest(),
                       'final_commit_created': False, 'ref_published': False},
          'source_product': handoff['product'], 'tuple': handoff['current_tuple'],
          'complete_git_trees_reencoded': [len(old_dirs), len(new_dirs)],
          'changed': changed, 'unchanged_other_files_git_mode_and_full_pins': True,
          'expected_inventory_gzip': {**pin(compressed), 'decoded_bytes': len(raw)},
          'new_delivery_known': True, 'physical_whole_source_qualified': False,
          'native_qualified': False, 'installed_qualified': False}
(P / 'r8v6-expected-whole-source.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({'prepared': report['prepared'], 'changes': len(changed),
                  'report': pin((P / 'r8v6-expected-whole-source.json').read_bytes()),
                  'inventory_gzip': report['expected_inventory_gzip']}))
