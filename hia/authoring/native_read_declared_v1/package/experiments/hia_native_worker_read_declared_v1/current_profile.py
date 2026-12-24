"""Exact selected implementation source domain for the explicit native read development profile.

This domain is independent of the retained Core7f and historical full-Worker
inventories. A component source or native result grants no cold, installation,
public provider, release or recovery authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
from hashlib import sha1
import json
from pathlib import Path
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
HERE = Path(__file__).resolve().parent
CORE = {'commit': '8cae6ed78abe9363252892582f172be37dda6163', 'tree': '4b4a535a229d2926c61ae89046aa26a556fb7879'}
FILES = 4802
PROFILE = 'declared-native-read-source-development-v1'
CATALOG = {'bytes': 679909, 'sha256': 'f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171'}
FALSE_BOUNDARIES = ('whole_worker_release_qualified', 'ordinary_mcp_worker_qualified', 'subject_publication_authorized', 'cold_qualified', 'installed_worker_qualified', 'release_or_recovery_qualified', 'final_release_pair_qualified')

def require(value, message):
    if not value:
        raise admission.SourceRefused(message)

def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def git_tree(rows):
    """Reconstruct the complete declared Git tree, including every mode."""
    require(type(rows) is dict and list(rows) == sorted(rows), 'source inventory is not sorted')
    tree = {}
    for name, pin in rows.items():
        parts = admission.relative_parts(name)
        require(type(pin) is dict and set(pin) == {'bytes', 'git_blob', 'mode'} and (type(pin['bytes']) is int) and (pin['bytes'] >= 0) and (pin['mode'] in ('100644', '100755')) and (type(pin['git_blob']) is str) and (len(pin['git_blob']) == 40) and all((c in '0123456789abcdef' for c in pin['git_blob'])), 'invalid current source entry')
        node = tree
        for part in parts[:-1]:
            require(part not in node or type(node[part]) is dict, 'source file/directory collision')
            node = node.setdefault(part, {})
        require(parts[-1] not in node, 'duplicate source path')
        node[parts[-1]] = (pin['mode'], pin['git_blob'])

    def emit(node):
        chunks = []
        for name, value in sorted(node.items(), key=lambda item: (item[0] + ('/' if type(item[1]) is dict else '')).encode()):
            mode, oid = ('40000', emit(value)) if type(value) is dict else value
            chunks.append(mode.encode() + b' ' + name.encode() + b'\x00' + bytes.fromhex(oid))
        raw = b''.join(chunks)
        return sha1(b'tree ' + str(len(raw)).encode() + b'\x00' + raw).hexdigest()
    return emit(tree)

def admit_manifest(value):
    require(type(value) is dict and value.get('schema') == 'hepta.hia.native-read-implementation-source.v2' and (value.get('profile') == PROFILE) and (value.get('core') == CORE) and (value.get('catalog') == CATALOG) and (value.get('historical_full_worker_authority_selected') is False) and (type(value.get('source_files')) is int) and (value['source_files'] == FILES) and (type(value.get('core_files')) is dict) and (len(value['core_files']) == FILES) and all((value.get(key) is False for key in FALSE_BOUNDARIES)), 'not the exact current development source profile')
    require(git_tree(value['core_files']) == CORE['tree'], 'complete current Git tree differs')

def load_manifest():
    raw = admission.read_regular(HERE / 'CURRENT_CORE_PINS.json')
    value = json.loads(raw, object_pairs_hook=admission.unique_object)
    require(canonical(value) == raw, 'current source manifest is not canonical')
    admit_manifest(value)
    return (value, raw)

def capture_core(root, manifest):
    admit_manifest(manifest)
    return admission.capture_core(root, manifest)
