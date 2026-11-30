"""Admit the complete actual combined259 product for independently named gates.

The historical 58/162/190/207 graphs retain their own unchanged gates. This
reader checks current source, every direct image, the real packed executable,
original I/O reconstruction, and independent descriptor ownership before any
derived observer is allowed to execute the current public binary.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import stat
import struct
import sys

PROFILE = 'authoring/runtime_combined259_qualification_v1/GRAPH.json'
PROFILE_BYTES = 69973
PROFILE_SHA256 = '9510d1a7f0cea5fd765352f0005bef1f31668e8e3390b0857edfe0139ca37ae7'
_SEQUENCE = 0


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read(path):
    path = Path(path).absolute()
    require(not any(item.is_symlink() for item in [path, *path.parents]), 'graph artifact symlink: ' + str(path))
    require(stat.S_ISREG(path.stat().st_mode), 'graph artifact is not a regular file: ' + str(path))
    return path.read_bytes()


def owned(owner, path):
    owner, path = Path(owner).resolve(strict=True), Path(path).absolute()
    require(path.is_relative_to(owner) and path.resolve(strict=True) == path,
            'graph artifact escaped its explicit build owner')
    return path


def pinned(path, expected):
    raw = read(path)
    require(pin(raw) == {k: expected[k] for k in ('bytes', 'sha256')}, 'complete artifact identity differs: ' + str(path))
    return raw


def elf_segments(raw):
    require(raw[:7] == b'\x7fELF\x02\x01\x01' and len(raw) >= 64, 'actual x86-64 ELF is required')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(header[1] == 2 and header[2] == 62 and header[8] == 64 and header[9] == 56,
            'public ELF machine, type or header differs')
    offset, count = header[5], header[10]
    require(count > 0 and offset + count * 56 <= len(raw), 'public ELF program headers escape the executable')
    rows = [struct.unpack_from('<IIQQQQQQ', raw, offset + index * 56) for index in range(count)]
    require(all(row[0] != 3 for row in rows), 'public ELF must not require a dynamic interpreter')
    require(any(row[0] == 0x6474e551 and not row[1] & 1 for row in rows), 'public ELF non-executable stack differs')
    loads = [row for row in rows if row[0] == 1]
    require(loads and all(row[5] <= row[6] and row[2] + row[5] <= len(raw)
                         and row[1] & 3 != 3 for row in loads), 'public ELF load extent or W/X policy differs')
    require(any(row[1] & 1 and row[3] <= header[4] < row[3] + row[6] for row in loads),
            'public ELF entrypoint escaped its executable segment')
    return [dict(flags=row[1], file_offset=row[2], address=row[3], file_bytes=row[5], memory_bytes=row[6]) for row in loads]


def object_text_symbols(raw):
    """Read the actual relocation-free mechanical object's text and symbols."""
    require(raw[:7] == b'\x7fELF\x02\x01\x01' and len(raw) >= 64, 'mechanical ELF object is malformed')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(header[1] == 1 and header[2] == 62 and header[8] == 64 and header[11] == 64,
            'mechanical object machine or section format differs')
    at, count, names_index = header[6], header[12], header[13]
    require(count > 0 and names_index < count and at + count * 64 <= len(raw), 'mechanical object sections escape')
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, at + i * 64) for i in range(count)]

    def section_bytes(index):
        require(0 <= index < len(sections), 'mechanical section index differs')
        row = sections[index]
        require(row[4] + row[5] <= len(raw), 'mechanical section bytes escape')
        return raw[row[4]:row[4] + row[5]]

    def name(strings, offset):
        require(offset < len(strings), 'mechanical symbol name escapes')
        end = strings.find(b'\0', offset)
        require(end >= offset, 'mechanical symbol name is incomplete')
        return strings[offset:end].decode('ascii')

    names = section_bytes(names_index)
    text_indices = [i for i, row in enumerate(sections) if name(names, row[0]) == '.text']
    require(len(text_indices) == 1, 'one mechanical text section is required')
    text_index = text_indices[0]
    text = section_bytes(text_index)
    symbols = {}
    for i, row in enumerate(sections):
        require(row[1] not in (4, 9) or row[5] == 0, 'mechanical object retains a relocation')
        if row[1] != 2:
            continue
        require(row[9] == 24 and row[5] % 24 == 0, 'mechanical symbol record width differs')
        table, strings = section_bytes(i), section_bytes(row[6])
        for offset in range(0, len(table), 24):
            key_at, info, other, section, value, size = struct.unpack_from('<IBBHQQ', table, offset)
            if section != text_index:
                continue
            key = name(strings, key_at)
            if key:
                require(value <= len(text) and (key not in symbols or symbols[key] == value),
                        'mechanical text symbol extent or identity differs')
                symbols[key] = value
    require('_start' in symbols, 'actual mechanical entry symbol is absent')
    return text, symbols


def packed_layout(prefix, images, patches):
    """Reconstruct the original packer's fixed layout, with path-distinct images.

    Images may contain equal bytes or nested copies of other images. Their
    independently owned physical positions, rather than occurrence counts,
    identify the actual complete image retained in the executable.
    """
    require(len(prefix) >= 256 and images and all(images), 'complete pack inputs are required')
    result = bytearray(prefix)
    positions = []
    for image in images:
        result += bytes(-len(result) % 16)
        positions.append(len(result))
        result += image
    text_end = len(result)
    result += bytes(-len(result) % 4096)
    for kind, at, index in patches:
        require(kind in (1, 2) and 0 <= index < len(images)
                and 256 <= at and at + (8 if kind == 1 else 4) <= len(prefix),
                'fixed packed image patch escapes its original prefix')
        if kind == 1:
            struct.pack_into('<Q', result, at, 4194304 + positions[index])
        else:
            displacement = positions[index] - at - 4
            require(0 <= displacement <= 0x7fffffff, 'fixed image call displacement differs')
            struct.pack_into('<I', result, at, displacement)
    struct.pack_into('<QQ', result, 96, text_end, text_end)
    struct.pack_into('<QQQ', result, 128, len(result), 4194304 + len(result), 4194304 + len(result))
    return bytes(result), positions


def admit_build(source, manifest):
    global _SEQUENCE
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0,
            'combined259 observations require isolated Python with assertions enabled')
    root, manifest = Path(source).resolve(strict=True), Path(manifest).resolve(strict=True)
    profile_raw = read(root / PROFILE)
    require(len(profile_raw) == PROFILE_BYTES and hashlib.sha256(profile_raw).hexdigest() == PROFILE_SHA256,
            'fixed combined259 graph authority differs')
    profile = json.loads(profile_raw)
    require(profile['schema'] == 'hepta.runtime.combined259.qualification-graph.v1', 'graph authority schema differs')
    for name, identity in profile['source_inputs'].items():
        pinned(root / name, identity)
    # Load the ordinary current source checker. It runs both complete original
    # 1539/615 source checks before admitting the new physical source inventory.
    sys.path.insert(0, str(root / 'scripts'))
    spec = importlib.util.spec_from_file_location('_combined259_current_builder', root / 'scripts/public_nine_build.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    binding = builder.source_check(root)
    raw = read(manifest)
    md = json.loads(raw)
    require(md['schema'] == 'hepta.runtime.public-task-batch-extract-build.v1' and md['status'] == 'PASS',
            'complete normal public build did not pass')
    require(md['source_root'] == str(root) and md['source_binding'] == binding,
            'current source identity differs from the actual public build')
    build_root = Path(md['build_root']).resolve(strict=True)
    owned(build_root, manifest)
    require(md['manifest_path'] == str(manifest), 'manifest execution origin differs')
    require(md['physical_images'] == 158 and md['runtime_hia_images'] == 259
            and len(md['members']) == 154 and md['private_slots'] == 105,
            'actual combined259 graph extent differs')
    require(md['compiler_commit'] == profile['compiler_commit']
            and md['compiler_image_sha256'] == profile['compiler_image_sha256'], 'actual compiler identity differs')
    for key in ('private_instance_fixture', 'private_task_pump_fixture', 'private_task_pump_trace',
                'private_publication_trace', 'actual_fixture_private_selectors'):
        require(md[key] is False, 'private fixture cannot substitute for the combined259 public binary')
    for key in ('extra', 'config', 'view', 'fence'):
        require(md[key + '_table'] == profile['tables'][key], 'complete descriptor table differs: ' + key)
    require(md['file_gateway_slots'] == list(range(98, 105)) and md['file_frontend_selector'] == 23
            and md['file_selection_config_query'] == 20 and md['file_transport_config_queries'] == [17, 19]
            and md['ssh_active_context_offset'] == 504 and md['ssh_shared_process_hub_offsets'] == [224, 232]
            and md['ssh_request_owned_node_span'] == [2592, 3544]
            and md['private_descriptor_base'] == 8192 and md['private_engine_bytes'] == 16384
            and md['private_work_high'] == 14912 and md['private_output_high'] == 14920,
            'independent current and generic SSH ownership layout differs')
    require(md['original_catalog_declaration_input_count'] == 136 and md['installed_catalog_profile'] == 136
            and md['advertised_catalog_tools_by_presence'] == {'0': 10, '1': 113, '3': 124, '5': 118,
                '7': 129, '9': 119, '11': 130, '13': 125, '15': 136}, 'complete original catalog policy differs')
    binary = owned(build_root, manifest.parent / md['elf'])
    elf = pinned(binary, dict(bytes=md['elf_bytes'], sha256=md['elf_sha256']))
    segments = elf_segments(elf)
    images, input_pins, member_sources = {}, {}, {}
    for expected, row in zip(profile['members'], md['members'], strict=True):
        require({k: row[k] for k in ('name', 'source', 'buffer_profile')}
                == {k: expected[k] for k in ('name', 'source', 'buffer_profile')}, 'direct HIA member order or profile differs')
        source_raw = pinned(root / expected['source'], expected['identity'])
        require(row['source_sha256'] == hashlib.sha256(source_raw).hexdigest(), 'direct HIA source identity differs')
        path = owned(build_root, row['manifest'])
        module_raw = read(path)
        require(hashlib.sha256(module_raw).hexdigest() == row['manifest_sha256'], 'direct HIA manifest identity differs')
        module = json.loads(module_raw)
        require(module['schema'] == 'hepta.runtime.native-module.v1' and module.get('standalone') is None
                and module.get('buffer_profile', 'standard') == expected['buffer_profile']
                and module['compiler_commit'] == profile['compiler_commit']
                and module['compiler_sha256'] == profile['compiler_image_sha256'], 'direct HIA compiler/profile differs')
        require(read(owned(build_root, path.parent / module['source'])) == source_raw
                and module['source_sha256'] == row['source_sha256'], 'direct HIA copied source differs')
        image = owned(build_root, path.parent / module['image'])
        data = pinned(image, dict(bytes=row['image_bytes'], sha256=row['image_sha256']))
        require(module['image_sha256'] == row['image_sha256'], 'direct HIA image identity differs')
        images[row['name']] = image
        input_pins[str(path)] = pin(module_raw)
        input_pins[str(image)] = pin(data)
        member_sources[row['name']] = row['source_sha256']
    direct_images = dict(images)
    require(set(md['boundary_sources']) == {'scripts/config_mcp_grow_adapter.S', 'scripts/runtime_mcp_transport.S',
                                         *builder.BOUNDARIES}, 'complete mechanical source domain differs')
    for name, digest in md['boundary_sources'].items():
        require(binding['files'][name]['sha256'] == digest, 'actual mechanical source differs')
    io = md['public_io_dependencies']
    require(io['runtime_hia_image_instances'] == 93, 'retained original I/O image domain differs')
    inverse = io['combined_source_inverse']
    require(inverse['complete_source_before_after_equal'] is True
            and inverse['combined_graph_qualified'] is False, 'original I/O source inverse or scope differs')
    result_path = owned(build_root, inverse['result']['path'])
    result_raw = pinned(result_path, inverse['result'])
    result = json.loads(result_raw)
    require(result['source_count'] == 1539 and result['original_io_builder_unchanged'] is True
            and result['complete_original_source_before_after_equal'] is True
            and result['compiler_sha256'] == profile['compiler_image_sha256'], 'original I/O reconstruction receipt differs')
    require(sorted(result['images']) == profile['io_image_names'], 'original I/O image names differ')
    for name, filename in result['images'].items():
        path = owned(build_root, filename)
        data = read(path)
        images[name] = path
        input_pins[str(path)] = pin(data)
    catalog = md['public_catalog_dependency']
    require(catalog['runtime_hia_images'] == 5 and catalog['additional_runtime_hia_images'] == 4
            and catalog['complete_declaration_input_count'] == 136, 'full catalog capability domain differs')
    catalog_path = owned(build_root, catalog['flat_image'])
    catalog_raw = pinned(catalog_path, catalog['flat_image_pin'])
    catalog_manifest = owned(build_root, catalog['build_manifest'])
    catalog_manifest_raw = pinned(catalog_manifest, catalog['build_manifest_pin'])
    catalog_build = json.loads(catalog_manifest_raw)
    require(catalog_build == catalog['build'] and catalog_build['status'] == 'PASS'
            and catalog_build['runtime_images'] == ['owner', 'policy', 'value', 'sdk', 'retained'],
            'actual full catalog build identity differs')
    retained = read(direct_images['catalog'])
    retained_row = catalog_build['members']['retained']
    retained_image = owned(build_root, catalog_manifest.parent / retained_row['image'])
    require(pinned(retained_image, retained_row['image_pin']) == retained
            and retained_row['image_pin'] == catalog['original_public_catalog_retained_image'],
            'original direct catalog is not the actual retained catalog member')
    retained_at = catalog_build['image_offsets']['retained'] - 256
    require(catalog_build['flat_image']['container_offset'] == 256 and retained_at >= 0
            and catalog_raw[retained_at:retained_at + len(retained)] == retained,
            'complete original catalog image differs at its actual nested position')
    input_pins[str(catalog_manifest)] = pin(catalog_manifest_raw)
    input_pins[str(retained_image)] = pin(retained)
    images['catalog'] = catalog_path
    input_pins[str(catalog_path)] = pin(catalog_raw)
    port = md['packed_capabilities']['57']
    require(port['runtime_hia_images'] == 8, 'packed worker HIA member domain differs')
    # The capability is a normal sibling dependency of the current build root.
    port_path = Path(port['build_root']).resolve(strict=True) / 'bellman-port-packed.elf'
    require(port_path.is_relative_to(build_root.parent), 'packed worker capability escaped the build owner')
    port_raw = pinned(port_path, dict(bytes=port['elf_bytes'], sha256=port['elf_sha256']))
    images['bellman_port'] = port_path
    input_pins[str(port_path)] = pin(port_raw)
    physical = {}
    for slot, name in enumerate(profile['tables']['extra']):
        if name is not None:
            physical.setdefault(images[name], []).append('grow_image_' + str(slot))
    physical.setdefault(images['bellman_port'], []).append('grow_image_57')
    for row in profile['members']:
        physical.setdefault(images[row['name']], []).append('member_' + row['name'])
    require(len(physical) == 158, 'complete actual physical image inventory differs')
    require(md['physical_image_members'] == [next(name for name, image in images.items() if image == path)
                                           for path in physical], 'physical image member order differs')
    # The normal HIA packer publishes physical paths and offsets. Bind them to
    # the actual object symbols, all table patches and the complete native
    # input/output; no assumption about globally unique image bytes is made.
    ordered = list(physical)
    indices = {image: i for i, image in enumerate(ordered)}
    object_path = owned(build_root, manifest.parent / 'bridge.o')
    object_raw = read(object_path)
    require(hashlib.sha256(object_raw).hexdigest() == md['object_sha256'], 'actual mechanical object identity differs')
    text, symbols = object_text_symbols(object_raw)
    prefix_path = owned(build_root, manifest.parent / 'linked-prefix.elf')
    prefix = pinned(prefix_path, dict(bytes=md['link']['output_bytes'], sha256=md['link']['output_sha256']))
    require(prefix[256:256 + len(text)] == text and struct.unpack_from('<Q', prefix, 96)[0] == 256 + len(text)
            and struct.unpack_from('<Q', prefix, 24)[0] == 4194304 + 256 + symbols['_start'],
            'actual HIA linked prefix text differs from its complete mechanical object')
    configuration = {symbol: images[member] for symbol, member in zip(builder.CONFIG_SYMBOLS, profile['tables']['config'], strict=True)}
    configuration.update({name: images[name] for name in profile['tables']['fence']})
    configuration.update(text_publication_body=images['publisher_body'], text_publication_codec=images['rf_sha'],
                         text_publication_errno=images['publisher_errno'], publication_worker_pool=images['publisher_worker'],
                         jobs_audit_owner=images['jobs_audit'], jobs_audit_namespace=images['jobs_audit_namespace'],
                         jobs_audit_canonical=images['jobs_audit_canonical'], jobs_audit_sha=images['rf_sha'],
                         jobs_audit_errno=images['publisher_errno'])
    patches = [(2, 256 + symbols[name + '_call_displacement'], indices[image]) for name, image in configuration.items()]
    extra = {slot: images[name] for slot, name in enumerate(profile['tables']['extra']) if name is not None}
    extra[57] = images['bellman_port']
    patches.extend((1, 256 + symbols['grow_fixture_images'] + slot * 8, indices[image]) for slot, image in extra.items())
    for symbol, names in (
        ('runtime_grow_view_images', profile['tables']['view']),
        ('runtime_text_create_images', ['lc_spec', 'lc_read', 'lc_path', 'lc_mkdir', 'lc_write', 'key', 'cache']),
        ('runtime_text_body_images', ['tb_body', 'lc_read', 'key', 'tb_lock', 'tb_edit', 'tb_match', 'tb_history', 'tb_atomic', 'cache', 'tb_render', 'tb_unlink', 'view_error']),
        ('runtime_authority_images', ['authority', 'authority_record', 'authority_kdf', 'rf_sha', 'authority_aead', 'authority_nonce', 'authority_scope', 'authority_entropy', 'authority_loader']),
        ('runtime_batch_body_images', ['batch_body', 'batch_lock', 'key', 'tb_history', 'tb_atomic', 'cache', 'lc_read', 'tb_lock', 'tb_edit', 'batch_plan', 'endpoint', 'batch_verify', 'batch_apply', 'batch_render']),
        ('runtime_extract_body_images', ['extract_body', 'lc_read', 'key', 'tb_lock', 'tb_edit', 'extract_data', 'tb_history', 'tb_atomic', 'cache', 'lc_path', 'lc_mkdir', 'view_error', 'endpoint', 'extract_line_verify']),
        ('runtime_ssh_images', ['ssh_child', 'ssh_admission', 'ssh_core', 'ssh_io', 'ssh_future', 'ssh_file_adapter']),
    ):
        patches.extend((1, 256 + symbols[symbol] + slot * 8, indices[images[name]]) for slot, name in enumerate(names))
    packed = md['pack']
    raw_images = [read(path) for path in ordered]
    expected_elf, positions = packed_layout(prefix, raw_images, patches)
    require(packed['fresh_compile'] is True and packed['actual_return'] == 32
            and packed['prefix_text_offset'] == 256
            and packed['image_sources'] == [str(path) for path in ordered]
            and packed['image_offsets'] == positions and packed['fixed_patches'] == [list(row) for row in patches],
            'actual native pack provenance, physical positions or object-derived patches differ')
    require(elf == expected_elf, 'complete actual public ELF differs from the source-linked native layout')
    expected_link = b'HIALNK01' + struct.pack('<3Q', 1, 6, 0) + b'_start' + struct.pack('<Q', len(object_raw)) + object_raw
    expected_input = (b'HIAIMG02' + struct.pack('<4Q', len(prefix), len(ordered), len(patches), 0) + prefix
                      + b''.join(struct.pack('<Q', len(data)) for data in raw_images)
                      + b''.join(struct.pack('<3Q', *row) for row in patches) + b''.join(raw_images))
    expected_output = b'HIAIMR02' + struct.pack('<3Q', 0, len(elf), 0) + elf
    for name, expected, receipt, stem in (
        ('link.input.bin', expected_link, md['link'], 'input'),
        ('pack.input.bin', expected_input, packed, 'input'),
        ('pack.output.bin', expected_output, packed, 'output'),
    ):
        path = owned(build_root, manifest.parent / name)
        data = pinned(path, dict(bytes=receipt[stem + '_bytes'], sha256=receipt[stem + '_sha256']))
        require(data == expected, 'complete actual native pack/link stream differs: ' + name)
        input_pins[str(path)] = pin(data)
    for path, data in ((object_path, object_raw), (prefix_path, prefix)):
        input_pins[str(path)] = pin(data)
    physical_evidence = [dict(path=str(path), offset=at, **pin(data))
                         for path, at, data in zip(ordered, positions, raw_images, strict=True)]
    reproduction = md['combined_author_reproduction']
    reproduction_raw = pinned(owned(build_root, reproduction['path']), reproduction)
    authored = json.loads(reproduction_raw)
    require(authored['status'] == 'PASS' and authored['all_installed_product_bytes_equal'] is True
            and authored['source_before_after_equal'] is True and authored['original_source_views_verified'] is True,
            'complete normal product source reproduction differs')
    for filename, expected in input_pins.items():
        pinned(filename, expected)
    require(read(manifest) == raw and read(binary) == elf and read(root / PROFILE) == profile_raw,
            'actual product changed during complete graph admission')
    require(builder.source_check(root) == binding, 'complete source changed during graph admission')
    receipt = dict(schema='hepta.runtime.combined259.actual-build-admission.v1', status='PASS',
                   source_root=str(root), source_binding_sha256=binding['manifest_sha256'],
                   source_count=len(binding['files']), graph_profile=pin(profile_raw), manifest=pin(raw),
                   elf=pin(elf), elf_path=str(binary), load_segments=segments,
                   complete_physical_image_layout=physical_evidence,
                   complete_native_pack_input_output_equal=True, object_derived_patch_count=len(patches),
                   nested_original_catalog_offset=retained_at,
                   direct_members=154, physical_images=158, runtime_hia_images=259, descriptor_slots=105,
                   member_source_sha256=member_sources, actual_build_inputs=input_pins,
                   complete_original_1539_and_615_source_checks=True,
                   historical_native_pass_transferred=False, native_public_calls_executed=False)
    if os.environ.get('HIA_COMBINED259_ADMISSION_DIR'):
        folder = Path(os.environ['HIA_COMBINED259_ADMISSION_DIR']).resolve(strict=True)
        _SEQUENCE += 1
        with (folder / f'{os.getpid()}-{_SEQUENCE}.json').open('x') as stream:
            json.dump(receipt, stream, sort_keys=True, indent=2)
            stream.write('\n')
    return receipt
