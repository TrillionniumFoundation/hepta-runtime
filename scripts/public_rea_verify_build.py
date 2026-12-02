# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Construct the actual read-only REA capability and preserve its prior authors."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

AUTHOR = 'authoring/rea_verify'
PARENT = 'c72f73873fcd82c44f9240b3dae2edc6fe4cbcae'
NATIVE = ['flow', 'error', 'engine_packer', 'params', 'roots', 'gateway', 'frontend']
TABLE = ['owner', 'descriptor', 'flow', 'verify', 'canonical', 'sha', 'js', 'number',
         'finish', 'unique', 'span_number', 'error', 'file']
RETAINED = ['rea_file_actor', 'rea_descriptor_packer', 'rea_unique_json', 'rea_value_finish',
            'rea_evidence_verify', 'rea_evidence_canonical', 'rea_sha256_stream',
            'rea_sha256_stream_lowering', 'rea_js_number', 'serde_json', 'serde_json_span']


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def require(value, message):
    if not value:
        raise ValueError(message)


def read(root, name):
    from public_filebytes_build import read_source
    return read_source(root, name)


def source_paths(root):
    root = Path(root).resolve(strict=True)
    result = {AUTHOR + '/' + path.relative_to(root / AUTHOR).as_posix()
              for path in (root / AUTHOR).rglob('*')
              if path.is_file() and '__pycache__' not in path.parts}
    result.update('native/public_rea_verify_' + name + suffix
                  for name in NATIVE for suffix in ('.hepta', '_composition.json'))
    result.update('native/' + name + '.hepta' for name in RETAINED)
    result.update(['native/rea_evidence_verify_flow.hepta',
                   'native/rea_evidence_verify_flow_composition.json',
                   'src/mcp/server.rs'])
    result.update(['scripts/public_rea_verify_build.py', 'scripts/rea_public_verify_engine.S',
                   'scripts/rea_public_verify_code.json', 'scripts/runtime_rea_verify_body_bridge.S',
                   'scripts/runtime_rea_verify_worker.S', 'scripts/runtime_mcp_task_rea_verify.S',
                   'tests/hia_native/rea_verify_core.py', 'tests/hia_native/rea_verify_corpus.py',
                   'tests/hia_native/rea_verify_public.py', 'tests/hia_native/rea_verify_lifecycle.py',
                   'tests/hia_native/rea_verify_filesystem.py'])
    return sorted(result)


def constants(root):
    raw, _ = read(root, 'native/public_rea_verify_engine_packer_composition.json')
    composition = json.loads(raw)
    require(composition['roles'] == ['create', 'step', 'state', 'result', 'read_text', 'destroy'],
            'fixed REA owner exports changed')
    lines = ['.equ RRV_OWNER_' + name.upper() + ',' + str(offset)
             for name, offset in zip(composition['roles'], composition['entries'], strict=True)]
    lines += ['.equ RRV_DESCRIPTOR_CREATE,0', '.equ RRV_DESCRIPTOR_STEP,154',
              '.equ RRV_DESCRIPTOR_DESTROY,1831']
    return '\n'.join(lines) + '\n'


def private_fixture_source(root, name):
    """Extend only the private image table while keeping its original source."""
    raw, _ = read(root, name)
    source = raw.decode('utf-8')
    if name == 'scripts/runtime_mcp_filesystem_fixture.S':
        require(pin(raw) == dict(bytes=11941,
                sha256='24f0b8cea4d0384c6a47b9b1ddd0b8273047b3f6bb8d1cdc1a9b50576ce1da9f'),
                'complete original private fixture source changed')
        original = '.zero 784 /* 98 fixed slots; private extract selector64 remains a fixture alias. */'
        current = '.zero 872 /* 109 fixed slots; private extract selector64 remains a fixture alias. */'
        require(source.count(original) == 1 and current not in source,
                'original private fixture image table changed')
        derived = source.replace(original, current, 1)
        require(derived.replace(current, original, 1).encode('utf-8') == raw,
                'private fixture table source inverse changed')
        return derived
    return source


def pack(out, native, physical, configuration, images, view_images, view_slots, execute,
         source_root, *, create_images, body_images, authority_images, batch_images,
         extract_images, ssh_images=None, rea_verify_images=None):
    """Use the complete original HIA packing stages with one additional table.

    The original packer is a live input of the complete 615-file historical
    domain. Its installed bytes remain unchanged; this exact reversible view
    adds only the thirteen already constructed REA image addresses.
    """
    name = 'scripts/text_editor_create_private_pack.py'
    raw, _ = read(source_root, name)
    require(pin(raw) == dict(bytes=6762,
            sha256='bc88dd4cdd4cc6483c24572b64fac6f5b47a268c1e2444de594e9590309a7a7e'),
            'complete original HIA packing source changed')
    original = raw.decode('utf-8')
    old_signature = 'extract_images,ssh_images=None):\n'
    new_signature = 'extract_images,ssh_images=None,rea_verify_images=None):\n'
    anchor = '    raw_images=[image.read_bytes() for image in ordered]\n'
    additional = ("    if rea_verify_images is not None:\n"
                  "        if len(rea_verify_images)!=13:raise ValueError('private read-only REA table differs')\n"
                  "        for slot,image in enumerate(rea_verify_images):patches.append((1,256+symbols['runtime_rea_verify_images']+slot*8,indices[image]))\n")
    require(original.count(old_signature) == original.count(anchor) == 1
            and new_signature not in original and additional not in original,
            'original HIA packer extension anchors changed')
    derived = original.replace(old_signature, new_signature, 1).replace(anchor, additional + anchor, 1)
    require(derived.replace(additional + anchor, anchor, 1)
            .replace(new_signature, old_signature, 1).encode('utf-8') == raw,
            'complete original HIA packer source inverse changed')
    scope = {'__name__': 'runtime_public_rea_verify_packing_view',
             '__file__': str(Path(source_root) / name)}
    exec(compile(derived, scope['__file__'], 'exec'), scope)
    return scope['pack'](out, native, physical, configuration, images, view_images,
                         view_slots, execute, source_root, create_images=create_images,
                         body_images=body_images, authority_images=authority_images,
                         batch_images=batch_images, extract_images=extract_images,
                         ssh_images=ssh_images, rea_verify_images=rea_verify_images)


def build_images(root, builder, folder, manifests):
    name = 'runtime_public_rea_verify_core_build'
    spec = importlib.util.spec_from_file_location(name, Path(root) / AUTHOR / 'build_core.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    core = module.build_core(builder, root, {'number': manifests['value'], 'span_number': manifests['wide_value']})
    actual = {name: Path(core[name]['image']) if name in ('owner', 'descriptor', 'sha')
              else Path(core['modules'][name]['image']) for name in TABLE}
    require(actual['number'] == Path(core['modules']['number']['image']) and
            actual['span_number'] == Path(core['modules']['span_number']['image']),
            'shared original numeric images changed')
    result = {**core, 'table_roles': TABLE, 'table_images': [str(actual[name]) for name in TABLE],
              'additional_runtime_hia_images': 9, 'additional_native_owner_images': 2,
              'shared_existing_numeric_images': ['value', 'wide_value']}
    path = Path(folder) / 'REA_VERIFY_CORE.json'
    with path.open('xb') as stream:
        stream.write(encoded(result))
    return {'rea_verify_' + name: image for name, image in actual.items()}, result


def reproduce_sources(root, hepta, folder):
    """Execute the unchanged complete c72 author, then the new source authors.

    This is the exact 1742-file prior source closure, not a partial qualification
    archive projection. It is used only for source author reproduction. All
    old historical-domain readers still run on their original full inputs.
    """
    root, folder = Path(root).resolve(strict=True), Path(folder).resolve(strict=True)
    baseline_raw, _ = read(root, AUTHOR + '/original_runtime_mcp_sources.json')
    baseline = json.loads(baseline_raw)
    integration_raw, _ = read(root, AUTHOR + '/integration.json')
    integration = json.loads(integration_raw)
    require(integration['parent'] == PARENT and integration['original_binding'] == pin(baseline_raw)
            and len(baseline['sources']) == 1742, 'complete c72 source author parent changed')
    names = source_paths(root)
    before = {name: {'mode': mode, **pin(raw)} for name in names for raw, mode in [read(root, name)]}
    current = {}
    for name in sorted(baseline['sources']):
        raw, mode = read(root, name)
        current[name] = {'mode': mode, **pin(raw)}
    view = folder / 'rea-prior-author-source'
    view.mkdir()
    for name, expected in sorted(baseline['sources'].items()):
        raw, mode = read(root, name)
        change = integration['changes'].get(name)
        if change is not None:
            require(pin(raw) == change['after'], 'new integrated source changed: ' + name)
            value = raw.decode('utf-8')
            for edit in reversed(change['edits']):
                at, added, removed = edit['offset'], edit['new'], edit['old']
                require(value[at:at + len(added)] == added, 'new integration inverse differs: ' + name)
                value = value[:at] + removed + value[at + len(added):]
            raw = value.encode('utf-8')
        require(pin(raw) == expected, 'complete prior source author input differs: ' + name)
        destination = view / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as stream:
            stream.write(raw)
        destination.chmod(0o755 if mode == '100755' else 0o644)
    (view / 'native/runtime_mcp_sources.json').write_bytes(baseline_raw)
    processes = []

    def execute(label, command):
        started = time.monotonic()
        with (folder / (label + '.stdout')).open('xb') as stdout, (folder / (label + '.stderr')).open('xb') as stderr:
            result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, check=False)
        receipt = dict(label=label, command=command, returncode=result.returncode,
                       seconds=time.monotonic() - started,
                       stdout=pin((folder / (label + '.stdout')).read_bytes()),
                       stderr=pin((folder / (label + '.stderr')).read_bytes()),
                       new_aggregate_timeout=False)
        (folder / (label + '.process.json')).write_bytes(encoded(receipt))
        processes.append(receipt)
        require(result.returncode == 0 and receipt['stderr']['bytes'] == 0, 'actual REA source author failed: ' + label)

    prior = folder / 'rea-prior-source-reproduction'
    execute('rea-prior-source-author', [sys.executable, '-I', '-B',
            str(view / 'authoring/public_filebytes_combined_v1/rebuild_all.py'),
            '--source', str(view), '--hepta', str(hepta), '--output', str(prior)])
    old_report = json.loads((prior / 'REPRODUCTION.json').read_bytes())
    require(old_report['status'] == 'PASS' and old_report['product_count'] == 27
            and old_report['all_installed_product_bytes_equal'] and old_report['source_before_after_equal']
            and old_report['original_source_views_verified'], 'complete prior 27-product author failed')
    products = {}
    for item in NATIVE:
        author = 'engine' if item == 'engine_packer' else item
        output = folder / ('rea-source-' + item)
        execute('rea-author-' + item, [sys.executable, '-I', '-B', str(root / AUTHOR / ('author_' + author + '.py')),
                '--runtime', str(root), '--hepta', str(hepta), '--output', str(output)])
        for suffix in ('.hepta', '_composition.json'):
            name = 'native/public_rea_verify_' + item + suffix
            raw, _ = read(root, name)
            require((output / Path(name).name).read_bytes() == raw, 'new author product differs: ' + name)
            products[name] = pin(raw)
    for name, change in integration['changes'].items():
        raw, _ = read(root, name)
        previous = (view / name).read_text()
        for edit in change['edits']:
            at, removed, added = edit['offset'], edit['old'], edit['new']
            require(previous[at:at + len(removed)] == removed, 'prior integration author anchor differs: ' + name)
            previous = previous[:at] + added + previous[at + len(removed):]
        require(previous.encode() == raw and pin(raw) == change['after'], 'integrated product reproduction differs: ' + name)
        products[name] = pin(raw)
    for name, expected in baseline['sources'].items():
        require(pin((view / name).read_bytes()) == expected, 'prior author source changed during reproduction')
    require(names == source_paths(root) and
            before == {name: {'mode': mode, **pin(raw)} for name in names for raw, mode in [read(root, name)]},
            'REA author source changed during reproduction')
    require(current == {name: {'mode': mode, **pin(raw)} for name in current for raw, mode in [read(root, name)]},
            'current source changed during prior author reproduction')
    result = dict(schema='hepta.runtime.public-rea-verify.source-reproduction.v1', status='PASS',
                  parent=PARENT, source_before_after_equal=True, prior_source_files=1742,
                  prior_original_products=27, prior_author_unchanged=True, original_readers_unchanged=True,
                  products=products, processes=processes, native_executed=False, whole_runtime_qualified=False)
    path = folder / 'REA_VERIFY_REPRODUCTION.json'
    path.write_bytes(encoded(result))
    return {'path': str(path), **pin(path.read_bytes())}
