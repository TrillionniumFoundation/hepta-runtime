"""Construct native REA capabilities using the pinned compiler and real HIA.

Three runtime boundaries are mechanical images emitted by HIA. The SHA image
is an explicit HIA lowering of an independently compiled HIA source. Emitters
and the unlowered SHA are build inputs, not extra runtime image instances.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import struct

COMPILER_COMMIT = 'd3e2c90173cf733e42b299d0c4274df4b593a12f'
COMPILER_SHA256 = 'bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
RUNTIME_IMAGE_ORDER = ('rea_body', 'rea_file', 'rea_fd', 'rea_unique', 'wide_value',
                       'rea_finish', 'rea_flow_cap', 'rea_error', 'rea_flow',
                       'rea_record', 'rea_canonical', 'rea_sha', 'rea_js')
DIRECT_MEMBERS = (
    ('rea_gateway', 'rea_verify_gateway', 'history.v1'),
    ('rea_params', 'rea_verify_params', 'history.v1'),
    ('rea_roots', 'rea_verify_roots_projection', 'history.v1'),
    ('rea_error', 'rea_verify_file_error', 'history.v1'),
    ('rea_file', 'rea_file_actor', 'history.v1'),
    ('rea_unique', 'rea_unique_json', 'history.v1'),
    ('rea_finish', 'rea_value_finish', 'history.v1'),
    ('rea_flow', 'rea_evidence_verify_flow', 'history.v1'),
    ('rea_record', 'rea_evidence_verify', 'history.v1'),
    ('rea_canonical', 'rea_evidence_canonical', 'history.v1'),
    ('rea_js', 'rea_js_number', 'history.v1'),
)
BODY_ROLES = ('create', 'step', 'result', 'state', 'destroy', 'start', 'poll', 'cancel',
              'edit_begin', 'edit_commit', 'value_destroy')
FD_ENTRIES = {'create': 0, 'step': 154, 'take': 1744, 'destroy': 1831}
FLOW_ENTRIES = {'create': 0, 'step': 443, 'state': 2640, 'result': 2782,
                'read_text': 2892, 'take_value': 3055, 'destroy': 3223}
FD_SOURCE = '04764472d0557881c8740b722757c4550cb450690e7f3707fbcbb215a507146c'
FLOW_SOURCE = 'a58b6d0536ac97e2e914052be4fa2d442bd0d7b26640b56f5f1d21bf500ae5e7'
FD_FLAT = '14e65f19b70579d0f3d028687283209440dde7d52613385ed7038c8a8de39f2e'
FLOW_FLAT = '42fefe6a44c9d3d05510ece6d3153163d63df5f6dc4530a72e3ec4640084ee86'
SHA_BASE = '6bd1286795ebad907ea49ece9992613680046f963e37582c61e3a2b0efba5bff'
SHA_FLAT = '4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b'
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
IDENTITY = lambda raw: {'bytes': len(raw), 'sha256': SHA(raw)}
WORD = lambda value: int.from_bytes(value.encode(), 'little')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def source_paths(root: Path):
    names = {
        'scripts/rea_verify_build.py', 'scripts/rea_verify_body_engine.S',
        'scripts/runtime_mcp_rea_verify_bridge.S', 'scripts/runtime_mcp_task_rea_verify.S',
        'scripts/rea_verify_source_reproduction.py',
        'scripts/rea_descriptor_engine.S', 'scripts/rea_evidence_verify_flow_engine.S',
        'native/rea_descriptor_packer.hepta', 'native/rea_descriptor_composition.json',
        'native/rea_evidence_verify_flow_engine_packer.hepta',
        'native/rea_evidence_verify_flow_engine_packer_composition.json',
        'native/rea_verify_body_packer.hepta', 'native/rea_verify_body_packer_composition.json',
        'native/rea_sha256_stream.hepta', 'native/rea_sha256_stream_binding.json',
        'native/rea_sha256_stream_lowering.hepta', 'native/rea_sha256_stream_lowering_composition.json',
        'native/binary_codec_composition.json',
    }
    names.update('native/' + member[1] + '.hepta' for member in DIRECT_MEMBERS)
    names.update('native/' + name + '_composition.json' for name in
                 ('rea_verify_gateway', 'rea_verify_params', 'rea_verify_public_frontend',
                  'rea_verify_roots_projection', 'rea_verify_file_error'))
    for folder in ('authoring/rea_verify_public_v1', 'authoring/public_rea_verify',
                   'authoring/rea_verify_roots_v1', 'authoring/rea_verify_file_error_v1',
                   'authoring/rea_verify_generation_v1'):
        names.update(path.relative_to(root).as_posix() for path in (root / folder).rglob('*')
                     if path.is_file() and '__pycache__' not in path.parts)
    return tuple(sorted(names))


def constants(root: Path):
    metadata = json.loads((root / 'native/rea_verify_body_packer_composition.json').read_bytes())
    exports = metadata['mechanical']['exports']
    rows = ['.equ RVB_' + role.upper() + ',' + str(exports['rea_verify_body_' + role])
            for role in BODY_ROLES]
    rows += ['.equ RVFD_' + role.upper() + ',' + str(entry) for role, entry in FD_ENTRIES.items()]
    rows += ['.equ RVFLOW_' + role.upper() + ',' + str(entry) for role, entry in FLOW_ENTRIES.items()]
    return '\n'.join(rows) + '\n'


def _compile(builder, root, label, name, expected_source=None):
    path = root / ('native/' + label + '.hepta')
    raw = path.read_bytes()
    if expected_source is not None:
        require(SHA(raw) == expected_source, 'fixed native source differs: ' + label)
    manifest = builder.compile(name, path, standalone=None, buffer_profile='history.v1')
    content = manifest.read_bytes()
    metadata = json.loads(content)
    image = (manifest.parent / metadata['image']).read_bytes()
    require(metadata['compiler_commit'] == COMPILER_COMMIT
            and metadata['compiler_sha256'] == COMPILER_SHA256
            and metadata['source_sha256'] == SHA(raw)
            and metadata['image_sha256'] == SHA(image)
            and metadata['standalone'] is None
            and (manifest.parent / metadata['source']).read_bytes() == raw,
            'actual native construction identity differs: ' + label)
    return manifest, metadata, image


def _actual(manifest: Path, folder: Path, request: bytes, *, output_capacity: int,
            workspace_capacity: int, result_bytes: int):
    from hia_native_loader import NativeModule
    folder.mkdir(parents=True, exist_ok=False)
    raw_manifest = manifest.read_bytes()
    with NativeModule(manifest, manifest_sha256=SHA(raw_manifest)) as native:
        code, output, workspace = native.invoke_raw(request, output_capacity=output_capacity,
                                                    workspace_capacity=workspace_capacity,
                                                    output_fill=0xa5, workspace_fill=0)
    require(code == result_bytes and len(output) == output_capacity
            and len(workspace) == workspace_capacity,
            'actual native construction return or owned extent differs')
    require(output[result_bytes:] == b'\xa5' * (output_capacity - result_bytes),
            'native constructor changed unused output bytes')
    captures = {'input.bin': request, 'output.bin': output, 'workspace.bin': workspace}
    for name, data in captures.items():
        (folder / name).write_bytes(data)
    receipt = dict(schema='hepta.runtime.rea-verify-actual-native-construction.v1',
                   native_executed=True, code=code, manifest=str(manifest),
                   manifest_sha256=SHA(raw_manifest),
                   full_streams={name: IDENTITY(data) for name, data in captures.items()},
                   input_guard_unchanged=True, output_guard_unchanged=True,
                   workspace_guard_unchanged=True, unused_output_tail_unchanged=True,
                   original_reference_executed=False)
    (folder / 'native-return.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    return output[:result_bytes], receipt


def build_images(root: Path, builder, folder: Path):
    root = root.resolve(strict=True)
    products = folder / 'rea-capabilities'
    products.mkdir(parents=True, exist_ok=False)
    captured_names = (
        'native/rea_descriptor_packer.hepta', 'native/rea_descriptor_composition.json',
        'scripts/rea_descriptor_engine.S',
        'native/rea_evidence_verify_flow_engine_packer.hepta',
        'native/rea_evidence_verify_flow_engine_packer_composition.json',
        'scripts/rea_evidence_verify_flow_engine.S',
        'native/rea_verify_body_packer.hepta', 'native/rea_verify_body_packer_composition.json',
        'scripts/rea_verify_body_engine.S',
        'native/rea_sha256_stream.hepta', 'native/rea_sha256_stream_binding.json',
        'native/rea_sha256_stream_lowering.hepta', 'native/rea_sha256_stream_lowering_composition.json',
    )
    captured = {name: (root / name).read_bytes() for name in captured_names}
    body = json.loads(captured['native/rea_verify_body_packer_composition.json'])
    require(body['source'] == IDENTITY(captured['native/rea_verify_body_packer.hepta'])
            and body['mechanical']['source_sha256'] == SHA(captured['scripts/rea_verify_body_engine.S'])
            and body['mechanical']['reference_executed'] is False
            and body['mechanical']['elf_relocation_sections'] == [], 'body source/encoding inverse differs')
    body_entries = {role: body['mechanical']['exports']['rea_verify_body_' + role] for role in BODY_ROLES}
    body_size = body['mechanical']['flat_bytes']
    specifications = (
        ('rea_fd', 'rea_descriptor_packer', FD_SOURCE, b'HREAPQ01', 64, 2051, FD_FLAT, FD_ENTRIES,
         [WORD('HREAPK01'), 2115, 2051, *FD_ENTRIES.values(), 0]),
        ('rea_flow_cap', 'rea_evidence_verify_flow_engine_packer', FLOW_SOURCE, b'HRGVPQ01',
         96, 3755, FLOW_FLAT, FLOW_ENTRIES,
         [WORD('HRGVPK01'), 1, 96, 3755, *FLOW_ENTRIES.values(), 0]),
        ('rea_body', 'rea_verify_body_packer', SHA(captured['native/rea_verify_body_packer.hepta']),
         b'HRVBPQ01', 128, body_size, body['mechanical']['flat_sha256'], body_entries,
         [WORD('HRVBPK01'), 1, 128, body_size, *body_entries.values(), 0]),
    )
    images = {}
    reports = {}
    for key, label, expected_source, magic, header_size, flat_size, flat_sha, entries, words in specifications:
        manifest, meta, image = _compile(builder, root, label, folder.name + '-' + key + '-emitter', expected_source)
        request = magic + struct.pack('<QQ', 1, 0)
        output_folder = products / key
        frame, receipt = _actual(manifest, output_folder, request, output_capacity=1 << 20,
                                  workspace_capacity=0, result_bytes=header_size + flat_size)
        header = struct.pack('<' + 'Q' * len(words), *words)
        require(len(header) == header_size and frame[:header_size] == header
                and SHA(frame[header_size:]) == flat_sha, 'actual HIA emission differs: ' + key)
        (output_folder / 'emitted-frame.bin').write_bytes(frame)
        path = output_folder / 'module.image.bin'
        path.write_bytes(frame[header_size:])
        images[key] = path
        reports[key] = dict(kind='mechanical-emitted-by-hia', source='native/' + label + '.hepta',
                            source_sha256=expected_source, image=str(path),
                            image_bytes=flat_size, image_sha256=flat_sha, entries=entries,
                            header_bytes=header_size, emitted_frame=IDENTITY(frame),
                            emitter_manifest=str(manifest), emitter_manifest_sha256=SHA(manifest.read_bytes()),
                            emitter_image_sha256=SHA(image), compiler_commit=COMPILER_COMMIT,
                            compiler_sha256=COMPILER_SHA256, actual_native_construction=receipt,
                            construction_assembler_used=False, reference_executed=False)
    base_manifest, base_meta, base_image = _compile(builder, root, 'rea_sha256_stream', folder.name + '-rea-sha-base')
    require(len(base_image) == 72900 and SHA(base_image) == SHA_BASE, 'actual HIA SHA base differs')
    stage_manifest, stage_meta, stage_image = _compile(builder, root, 'rea_sha256_stream_lowering',
                                                      folder.name + '-rea-sha-stage')
    request = b'HRSHST01' + struct.pack('<Q', len(base_image)) + base_image
    output_folder = products / 'rea_sha'
    image, receipt = _actual(stage_manifest, output_folder, request, output_capacity=1 << 20,
                              workspace_capacity=65536, result_bytes=86380)
    require(SHA(image) == SHA_FLAT, 'actual HIA SHA lowering differs')
    sha_path = output_folder / 'module.image.bin'
    sha_path.write_bytes(image)
    images['rea_sha'] = sha_path
    reports['rea_sha'] = dict(kind='hia-source-with-explicit-hia-lowering', image=str(sha_path),
                             image_bytes=len(image), image_sha256=SHA(image),
                             base_manifest=str(base_manifest), base_manifest_sha256=SHA(base_manifest.read_bytes()),
                             base_source_sha256=base_meta['source_sha256'], base_image_sha256=SHA(base_image),
                             stage_manifest=str(stage_manifest), stage_manifest_sha256=SHA(stage_manifest.read_bytes()),
                             stage_source_sha256=stage_meta['source_sha256'], stage_image_sha256=SHA(stage_image),
                             compiler_commit=COMPILER_COMMIT, compiler_sha256=COMPILER_SHA256,
                             actual_native_construction=receipt, construction_assembler_used=False,
                             reference_executed=False)
    builder._recheck()
    require(all((root / path).read_bytes() == raw for path, raw in captured.items()),
            'REA capability source changed during native construction')
    report = dict(schema='hepta.runtime.rea-verify-capabilities-build-recovery.v1', status='PASS',
                  compiler_commit=COMPILER_COMMIT, compiler_sha256=COMPILER_SHA256,
                  runtime_hia_images=1, runtime_mechanical_images=3, runtime_total_images=4,
                  emitted_or_lowered=reports, source_inputs={path: IDENTITY(raw) for path, raw in captured.items()},
                  runtime_image_order=list(RUNTIME_IMAGE_ORDER),
                  runtime_python_required=False, runtime_libc_required=False,
                  public_stdio_qualified=False, public_async_qualified=False)
    (products / 'manifest.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return images, report
