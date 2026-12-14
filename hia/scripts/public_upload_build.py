# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the fixed native upload helper and retain every prior public input."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import time

from public_health_build import source_paths as previous_paths, constants
from public_health_build import build_images as previous_images, verify_base as verify_previous
from hia_native_public_read_dependencies import pin, require, encoded

PREVIOUS_BINDING = dict(bytes=256235, sha256='92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f')
UPLOAD_ELF = dict(bytes=3731456, sha256='612f00e959cf895b3c1f23f5c2f00870d7e7d67029bc94f7c014acc6b79fc9f2')
RUNTIME_ROLES = ['json', 'receipt', 'bytes', 'value', 'policy', 'metadata', 'entropy', 'body',
                 'stat', 'codec', 'base64', 'read', 'publish', 'file_metadata', 'parent', 'error']


def verify_base(root):
    previous = verify_previous(root)
    author = root / 'authoring/public_binary_upload'
    profile = json.loads((author / 'PUBLIC_BASE.json').read_bytes())
    binding_path = author / 'public_base/native/runtime_mcp_sources.json'
    require(pin(binding_path) == profile['binding'] == PREVIOUS_BINDING,
            'complete retained public190 binding changed')
    binding = json.loads(binding_path.read_bytes())
    retained = set(profile['retained_paths'])
    require(len(binding['sources']) == profile['complete_source_count'] == 1214 and len(retained) == 5,
            'complete retained public190 extent changed')
    require(retained <= binding['sources'].keys(), 'public190 retained path was not originally bound')
    for name, expected in binding['sources'].items():
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts and str(relative) == name,
                'public190 source path escaped')
        path = (author / 'public_base' if name in retained else root) / relative
        require(path.is_file() and not path.is_symlink() and path.resolve() == path and pin(path) == expected,
                'complete public190 source inverse differs: ' + name)
    frozen = json.loads((author / 'FROZEN_INPUTS.json').read_bytes())
    require(frozen['historical_binding'] == PREVIOUS_BINDING and frozen['component_executable'] == UPLOAD_ELF,
            'upload input custody differs')
    for name, expected in frozen['files'].items():
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts and str(relative) == name,
                'upload frozen path escaped')
        path = root / relative
        require(path.is_file() and not path.is_symlink() and path.resolve() == path and pin(path) == expected,
                'upload frozen source differs: ' + name)
    return previous


def source_paths(root):
    paths = set(previous_paths(root))
    paths.update(['scripts/public_upload_build.py', 'scripts/hia_native_public_binary_upload.py',
                  'native/public_binary_upload_component.json', 'native/public_upload_integration_composition.json',
                  'asm/public_upload_ssh.S'])
    for prefix in ['authoring/public_binary_upload', 'runtime_support/binary_upload',
                   'tests/hia_native/public_binary_upload']:
        paths.update(path.relative_to(root).as_posix() for path in (root / prefix).rglob('*')
                     if path.is_file() and '__pycache__' not in path.parts)
    for name in ['public_upload_frontend', 'public_upload_io_gateway', 'public_upload_wire',
                 'binary_upload_params', 'jobs_audit_upload_append', 'jobs_audit_upload_event']:
        for suffix in ['.hepta', '_composition.json']:
            paths.add('native/' + name + suffix)
    return sorted(paths)


def build_upload_helper(root, build, folder):
    """Compile all sixteen fixed HIA owners and execute the HIA linker/packer."""
    component = json.loads((root / 'native/public_binary_upload_component.json').read_bytes())
    require(component['executable'] == UPLOAD_ELF and component['image_order'] == RUNTIME_ROLES
            and component['runtime_hia_images'] == 16
            and set(component['images']) == set(RUNTIME_ROLES + ['linker', 'packer']),
            'fixed upload component extent differs')
    package = root / 'runtime_support/binary_upload'
    require(pin(package / 'link_graph.py') == component['linker_script_pin'], 'upload linker recipe differs')
    author_reports = {}
    commands = {
        'root': [sys.executable, '-I', '-S', '-B', str(package / 'authoring/root/rebuild.py'),
                 '--hepta', str(build.hepta), '--output', str(folder / 'upload-root-authored')],
        'public': [sys.executable, '-I', '-S', '-B', str(root / 'authoring/public_binary_upload/rebuild.py'),
                   '--runtime', str(root), '--hepta', str(build.hepta), '--output', str(folder / 'upload-public-authored')],
    }
    for name, command in commands.items():
        started = time.monotonic()
        with (folder / ('upload-' + name + '-author.stdout')).open('xb') as stdout, \
             (folder / ('upload-' + name + '-author.stderr')).open('xb') as stderr:
            process = subprocess.run(command, cwd=root, stdout=stdout, stderr=stderr, check=False)
        receipt = dict(command=command, returncode=process.returncode, seconds=time.monotonic() - started,
                       stdout=pin(folder / ('upload-' + name + '-author.stdout')),
                       stderr=pin(folder / ('upload-' + name + '-author.stderr')))
        (folder / ('upload-' + name + '-author.process.json')).write_bytes(encoded(receipt))
        require(process.returncode == 0 and receipt['stderr']['bytes'] == 0, 'complete upload author reproduction failed: ' + name)
        report_path = folder / ('upload-' + name + '-authored') / 'REPRODUCTION.json'
        report = json.loads(report_path.read_bytes())
        require(report['status'] == 'PASS', 'upload author reproduction did not pass: ' + name)
        author_reports[name] = dict(path=str(report_path), **pin(report_path), process=receipt)
        if name == 'root':
            products = {(row['bytes'], row['sha256']) for row in report['products']}
            expected = [component['images'][role]['source_pin'] for role in ['json', 'receipt', 'value', 'policy', 'metadata', 'read']]
            expected += [pin(root / 'native/jobs_audit_upload_append.hepta'), pin(root / 'native/jobs_audit_upload_event.hepta')]
            expected += [{key: component['assembly']['read'][key] for key in ['bytes', 'sha256']}]
            require(all((row['bytes'], row['sha256']) in products for row in expected),
                    'complete installed upload root sources differ from actual author products')
    for name, expected in component['shared_assembly'].items():
        require(pin(root / name) == expected, 'retained upload shared carrier differs: ' + name)
    assembly = {}
    for role, row in component['assembly'].items():
        path = root / row['path']
        require(pin(path) == {key: row[key] for key in ['bytes', 'sha256']}, 'upload carrier differs: ' + role)
        assembly[role] = path
    require(set(assembly) == {'graph', 'metadata', 'body', 'parent', 'stdio', 'read'},
            'fixed upload carrier set differs')
    manifests = {}
    components = []
    names = {'stat': 'binary-parent-stat', 'codec': 'binary-parent-codec', 'base64': 'binary-parent-base64',
             'publish': 'binary-parent-publish', 'file_metadata': 'binary-parent-metadata'}
    historical_names = {'json': 'upload-json-actor-v3', 'receipt': 'upload-receipt-actor-v6', 'bytes': 'bytes',
                        'value': 'upload-json-value-safe-v1', 'policy': 'upload-receipt-value-v8'}
    for role in RUNTIME_ROLES + ['linker', 'packer']:
        row = component['images'][role]
        source = root / row['source']
        require(pin(source) == row['source_pin'], 'fixed upload HIA source differs: ' + role)
        manifest_path = build.compile(names.get(role, 'public-upload-' + role.replace('_', '-')),
                                      source, standalone=None, buffer_profile=row['buffer_profile'])
        manifest = json.loads(manifest_path.read_bytes())
        image = manifest_path.parent / manifest['image']
        authored_source = manifest_path.parent / manifest['source']
        require(pin(image) == row['image_pin'] and pin(authored_source) == row['source_pin']
                and manifest['compiler_commit'] == row['compiler_commit']
                and manifest['compiler_sha256'] == row['compiler_sha256'],
                'fresh upload native image differs: ' + role)
        manifests[role] = manifest_path
        components.append(dict(name=historical_names.get(role, role),
                               source=dict(path=str(authored_source), **pin(authored_source)),
                               manifest=dict(path=str(manifest_path), **pin(manifest_path)),
                               image=dict(path=str(image), **pin(image))))
    output = folder / 'public-binary-upload'
    handoff = folder / 'public-upload-fresh-inputs.json'
    handoff.write_bytes(encoded(dict(schema='hepta.runtime.upload.fresh-build-inputs.v1', components=components,
                                    original_component=pin(root / 'native/public_binary_upload_component.json'))))
    command = [sys.executable, '-I', '-S', '-B', str(package / 'link_graph.py'), '--runtime', str(root),
               '--assembly', str(assembly['graph']), '--handoff', str(handoff),
               '--linker', str(manifests['linker']), '--packer', str(manifests['packer']), '--output', str(output),
               '--metadata-assembly', str(assembly['metadata']), '--metadata-manifest', str(manifests['metadata']),
               '--entropy-manifest', str(manifests['entropy']), '--body-assembly', str(assembly['body']),
               '--body-manifest', str(manifests['body']), '--write-images', str(build.root / 'modules'),
               '--parent-assembly', str(assembly['parent']), '--parent-manifest', str(manifests['parent']),
               '--value-manifest', str(manifests['value']), '--policy-manifest', str(manifests['policy']),
               '--read-assembly', str(assembly['read']), '--read-manifest', str(manifests['read']),
               '--stdio-assembly', str(assembly['stdio']), '--error-manifest', str(manifests['error'])]
    started = time.monotonic()
    with (folder / 'binary-upload-build.stdout').open('xb') as stdout, (folder / 'binary-upload-build.stderr').open('xb') as stderr:
        process = subprocess.run(command, cwd=root, stdout=stdout, stderr=stderr, check=False)
    receipt = dict(command=command, returncode=process.returncode, seconds=time.monotonic() - started,
                   stdout=pin(folder / 'binary-upload-build.stdout'), stderr=pin(folder / 'binary-upload-build.stderr'))
    (folder / 'binary-upload-build.process.json').write_bytes(encoded(receipt))
    require(process.returncode == 0 and receipt['stderr']['bytes'] == 0, 'actual HIA upload link and pack failed')
    report = json.loads((output / 'BUILD.json').read_bytes())
    binary = output / 'binary-upload-graph.elf'
    require(report['status'] == 'ACTUAL_HIA_LINK_AND_PACK_PASS' and report['standalone_stdio_entry'] is True
            and report['image_order'] == RUNTIME_ROLES and pin(binary) == report['elf'] == UPLOAD_ELF,
            'complete qualified upload helper reproduction differs')
    report.update(process=receipt, author_reproduction=author_reports,
                  runtime_hia_images=16, fresh_runtime_compiles=16, fresh_build_tool_compiles=2,
                  complete_qualified_helper_reproduced=True)
    return binary, report


def build_images(root, build, folder):
    images, prior = previous_images(root, build, folder)
    binary, upload = build_upload_helper(root, build, folder)
    original = images['read_helpers'].read_bytes()
    require(original[:8] == b'HRRMIMG1' and original[40:64] == bytes(24), 'retained four-helper bundle shape differs')
    sizes = struct.unpack_from('<4Q', original, 8)
    require(len(original) == 64 + sum(sizes), 'retained complete helper lengths differ')
    data = binary.read_bytes()
    bundle = folder / 'public-upload-helper-images.bin'
    bundle.write_bytes(b'HRRMIMG1' + struct.pack('<7Q', *sizes, len(data), 0, 0) + original[64:] + data)
    images['read_helpers'] = bundle
    result = {**prior, 'schema': 'hepta.runtime.public-upload.packed-dependencies.v1', 'upload': upload,
              'helper_bundle': pin(bundle), 'helper_kinds_built': [1, 2, 3, 4, 5],
              'runtime_hia_image_instances': prior['runtime_hia_image_instances'] + 16,
              'public_routes_qualified': False}
    (folder / 'PUBLIC_UPLOAD_BUILD.json').write_bytes(encoded(result))
    return images, result
