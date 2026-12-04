#!/usr/bin/env python3
"""Create an explicit transport successor while preserving the semantic reader."""
import ast
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'runtime-r8-bytes-inventory-v1'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def definition(raw, name):
    text = raw.decode()
    node = next(n for n in ast.parse(text).body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == name)
    return ''.join(text.splitlines(keepends=True)[node.lineno-1:node.end_lineno])

before = (BASE / 'read_fixed_bytes_inventory.py').read_bytes()
assert pin(before) == {'bytes':22586,'sha256':'9a9ef0f3a5fbd639fb4ffc83eb27db482141ca42b099ad3d787e71c2387dc3a9','git_blob':'97a5f59671b41b884be28bbabb55b03788fdf726'}
text = before.decode()
edits = []
def change(old, new, count=1):
    global text
    assert text.count(old) == count, (old[:80], text.count(old), count)
    edits.append({'before':old,'after':new,'count':count})
    text = text.replace(old, new)

change('"""Inventory every byte of one fixed successful bytes ZIP; no semantic qualification."""',
       '"""Fully read one fixed original bytes ZIP with explicit lossless fragment transport."""')
change('import hashlib\n', 'import hashlib\nimport gzip\nimport io\n')
change('MAX_LOGICAL, MAX_MEMBER, MAX_RETAINED_ENCODED = 16 << 30, 64 << 20, 128 << 20\n',
       'MAX_LOGICAL, MAX_MEMBER, MAX_RETAINED_ENCODED = 16 << 30, 64 << 20, 128 << 20\n'
       'RAW_FRAGMENT = 32 << 20\n'
       'ROOT_PINS = {\n'
       '    SEAL: {"bytes": 1653506, "sha256": "5e48d6e06ed2ac66379d3d8c89f3efb1dc06f67a9bdb3703167b40e60792ed67",\n'
       '           "git_blob": "70861a2b32772d5180e5feee4b7d13cde98237e8"},\n'
       '    RESULT: {"bytes": 74295073, "sha256": "10ac9655ab233d9246754ef265ee51765394f2fc069ebf0860f0f40c1467fbdb",\n'
       '             "git_blob": "e5db5d9d312053d29a760745e57106d54f944270"}}\n')
start = text.index('def scan_zip(')
end = text.index('\ndef final_receipt(', start)
change(text[start:end], (HERE/'fragment_body.py.txt').read_text())
change('def final_receipt(helper, root, report, budget):',
       'def final_receipt(helper, root, report, budget, fragments=None):')
change('        saved = helper.durable_json(root / "report.json", report)\n',
       '        raw_report = (json.dumps(report, sort_keys=True, indent=2) + "\\n").encode()\n'
       '        require(len(raw_report) <= MAX_MEMBER, "final complete report exceeds original 64 MiB bound")\n'
       '        saved = helper.durable_json(root / "report.json", report)\n'
       '        retention = None\n'
       '        if report["status"] == "COMPLETE_FIXED_BYTES_ZIP_STREAM_INVENTORY":\n'
       '            retention = final_retention_bound(helper, root, report, budget, fragments)\n')
change('                          "native_or_installed_qualification": False}, sort_keys=True), flush=True)',
       '                          "native_or_installed_qualification": False,\n'
       '                          "final_retention": retention}, sort_keys=True), flush=True)')
change('COMPLETE_FIXED_BYTES_ZIP_STREAM_INVENTORY', 'COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK', 3)
change('"schema": "hepta.runtime.r8-fixed-bytes-stream-inventory.v1"',
       '"schema": "hepta.runtime.r8-fixed-bytes-fragmented-readback.v2"')
change('              "logical_limit": MAX_LOGICAL, "per_member_limit": MAX_MEMBER,\n',
       '              "logical_limit_all_decode_passes": MAX_LOGICAL,\n'
       '              "encoded_fragment_limit": MAX_MEMBER, "raw_fragment_target": RAW_FRAGMENT,\n'
       '              "legacy_plain_member_limit_unchanged": MAX_MEMBER,\n')
change('    helper = None\n', '    helper = None\n    fragments = None\n')
change('        scan_zip(helper, archive, expected, root / "selected", budget, report)',
       '        fragments = scan_zip(helper, archive, expected, root / "selected", budget, report)')
change('        return 0 if final_receipt(helper, root, report, budget) else 1',
       '        return 0 if final_receipt(helper, root, report, budget, fragments) else 1')
after = text.encode()
inverse = text
for edit in reversed(edits):
    assert inverse.count(edit['after']) == edit['count'], edit['after'][:80]
    inverse = inverse.replace(edit['after'],edit['before'])
assert inverse.encode() == before
unchanged = ['require','pin','stamp','read_source','load_helper','Budget','full_hash',
             'read_member','verify_api','report_domain']
assert all(definition(before,name) == definition(after,name) for name in unchanged)
compile(after,str(HERE/'read_fixed_bytes_fragments.py'),'exec')
(HERE/'read_fixed_bytes_fragments.py').write_bytes(after)
(HERE/'read_fixed_bytes_inventory.py').write_bytes(before)
(HERE/'transport_original_artifact.py').write_bytes((BASE/'transport_original_artifact.py').read_bytes())
report = {'schema':'hepta.runtime.fixed-bytes-fragment-transport-exact-successor.v2',
          'before':pin(before),'after':pin(after),'edits':edits,
          'whole_inverse_equal':True,'unchanged_complete_definitions':unchanged,
          'old_plain_transport_hold_retained':True,'fragment_transport_is_explicit_new_version':True,
          'controls':'NOT_RUN','original_artifact_execution':False}
(HERE/'exact-successor.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({'before':pin(before),'after':pin(after),'edits':len(edits),
                  'unchanged_complete_definitions':unchanged},sort_keys=True))
