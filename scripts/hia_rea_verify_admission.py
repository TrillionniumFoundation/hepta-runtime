"""Admit the complete actual REA public product for independently named gates.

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

PROFILE = 'authoring/runtime_rea_verify_qualification_v1/GRAPH.json'
PROFILE_BYTES = 132394
PROFILE_SHA256 = 'c08dee1dce35b79daefea2e20d4d51e6949f5c80b7de88a11241916a4fe3f9d8'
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


def text_only_object_layout(raw, text):
    """Check the allocation premise of the fixed HIA linker's prefix formula."""
    require(len(raw) >= 64, 'short mechanical object')
    h = struct.unpack_from('<16sHHIQQQIHHHHHH', raw)
    require(h[0][:7] == b'\x7fELF\x02\x01\x01' and h[1:4] == (1, 62, 1)
            and h[8] == 64 and h[11] == 64, 'mechanical object format differs')
    at, count, names_index = h[6], h[12], h[13]
    require(0 < count <= 4096 and names_index < count
            and at + count * 64 <= len(raw), 'mechanical sections escape')
    rows = [struct.unpack_from('<IIQQQQIIQQ', raw, at + i * 64)
            for i in range(count)]
    names_row = rows[names_index]
    require(names_row[4] + names_row[5] <= len(raw), 'section names escape')
    names = raw[names_row[4]:names_row[4] + names_row[5]]
    rx_end, rw_end, text_rows, allocated = 256, 0, [], []
    for i, row in enumerate(rows):
        require(row[0] < len(names), 'section name offset escapes')
        end = names.find(b'\0', row[0])
        require(end >= row[0], 'unterminated section name')
        name = names[row[0]:end]
        kind, flags, offset, size, alignment = row[1], row[2], row[4], row[5], row[8] or 1
        require(alignment <= 4096 and alignment & (alignment - 1) == 0,
                'section alignment differs from fixed linker')
        require(kind not in (4, 9) or size == 0, 'mechanical object retains relocations')
        require(kind == 8 or offset + size <= len(raw), 'section bytes escape')
        if name == b'.text':
            text_rows.append(i)
            require(kind == 1 and flags == 6 and size == len(text)
                    and raw[offset:offset + size] == text,
                    'actual .text identity, type or flags differ')
        if not flags & 2:
            continue
        require(kind in (1, 8) and not flags & ~7
                and flags & 5 != 5 and not (kind == 8 and flags & 4),
                'allocated section is outside original linker profile')
        require(name == b'.text' or size == 0,
                'text-only graph has another nonempty allocated section')
        start = ((rw_end if flags & 1 else rx_end) + alignment - 1) & -alignment
        if flags & 1:
            rw_end = start + size
        else:
            rx_end = start + size
        allocated.append({'index': i, 'name': name.decode('ascii'), 'type': kind,
                          'flags': flags, 'bytes': size, 'alignment': alignment,
                          'segment_relative_start': start})
        if name == b'.text':
            require(start == 256, 'text alignment changes fixed prefix layout')
    require(len(text_rows) == 1 and rx_end == 256 + len(text) and rw_end == 0,
            'allocated section geometry differs from text-only prefix')
    return allocated


def expected_linked_prefix(text, start):
    """Reproduce f0/f1/f6 of the source-pinned original HIA static linker.

    Its ELF entry is a stack-aligning stub at 232 which calls _start and exits
    with its return value. Headers, stub, complete text and page padding all
    belong to the comparison; an entry pointing directly at _start does not.
    """
    require(isinstance(text, bytes) and type(start) is int and 0 <= start < len(text),
            'entry must name a byte in the complete .text')
    text_end = 256 + len(text)
    file_end = (text_end + 4095) & -4096
    require(file_end <= 8 << 20, 'prefix exceeds original linker output domain')
    result = bytearray(file_end)
    struct.pack_into('<16sHHIQQQIHHHHHH', result, 0,
                     b'\x7fELF\x02\x01\x01' + bytes(9), 2, 62, 1,
                     0x400000 + 232, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    struct.pack_into('<IIQQQQQQ', result, 64,
                     1, 5, 0, 0x400000, 0x400000, text_end, text_end, 4096)
    struct.pack_into('<IIQQQQQQ', result, 120,
                     1, 6, file_end, 0x400000 + file_end,
                     0x400000 + file_end, 0, 0, 4096)
    struct.pack_into('<IIQQQQQQ', result, 176,
                     0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    result[232:239] = bytes.fromhex('31ed4883e4f0e8')
    struct.pack_into('<i', result, 239, 256 + start - 243)
    result[243:256] = bytes.fromhex('4889c7b83c0000000f050f0b00')
    result[256:text_end] = text
    return bytes(result)


def require_complete_linked_prefix(obj, text, symbols, actual_prefix):
    allocated = text_only_object_layout(obj, text)
    require('_start' in symbols, 'mechanical entry symbol is absent')
    expected = expected_linked_prefix(text, symbols['_start'])
    require(actual_prefix == expected,
            'actual HIA linked prefix differs from complete fixed-linker layout')
    return allocated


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


def admit_source_generation(root, profile, previous_source):
    """Admit the complete predecessor through its unchanged readers."""
    sys.path.insert(0, str(root / 'scripts'))
    spec = importlib.util.spec_from_file_location('_rea_source_generation', root / 'scripts/rea_verify_source_reproduction.py')
    generation = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generation)
    transition = generation.admit(root, previous_source)
    require(transition['generation'] == profile['source_generation'],
            'REA source generation differs from graph authority')
    data, previous = generation.profile(root)
    old = generation.original(root)
    old.verify_view(previous_source, previous)
    original_check = old.original_source_check(previous_source, previous)
    previous_profile_raw = pinned(previous_source / 'authoring/runtime_combined259_qualification_v1/GRAPH.json',
                                  profile['previous_graph'])
    previous_reader_path = previous_source / 'scripts/hia_combined259_admission.py'
    previous_reader_raw = pinned(previous_reader_path, profile['previous_reader'])
    reader_spec = importlib.util.spec_from_file_location('_rea_previous_combined259_admission', previous_reader_path)
    reader = importlib.util.module_from_spec(reader_spec)
    reader_spec.loader.exec_module(reader)
    old_graph = json.loads(previous_profile_raw)
    old_generation = reader.admit_source_generation(previous_source, old_graph)
    observed = {name: pin(pinned(root / name, expected))
                for name, expected in profile['source_inputs'].items()}
    require(read(previous_reader_path) == previous_reader_raw
            and read(previous_source / 'authoring/runtime_combined259_qualification_v1/GRAPH.json') == previous_profile_raw,
            'unchanged predecessor readers changed during admission')
    old.verify_view(previous_source, previous)
    require(generation.admit(root, previous_source) == transition
            and all(pin(read(root / name)) == expected for name, expected in observed.items()),
            'complete authored source changed during graph admission')
    return dict(schema='hepta.runtime.rea-verify.source-admission.v1',
                generation=transition, previous_source_check=original_check,
                previous_read_repair=old_generation, source_input_count=len(observed),
                complete_predecessor_byte_and_mode_inverse=True,
                unchanged_original_source_check_executed=True,
                unchanged_original_read_repair_reader_executed=True,
                native_execution_inferred=False)


def admit_rea_capabilities(root, profile, md, build_root, images, input_pins):
    """Check every real HIA emission/lowering input, output and owned image."""
    cap = md['rea_verify_capabilities']
    require(cap['schema'] == 'hepta.runtime.rea-verify-capabilities-build-recovery.v1'
            and cap['status'] == 'PASS'
            and cap['runtime_hia_images'] == 1 and cap['runtime_mechanical_images'] == 3
            and cap['runtime_total_images'] == 4
            and cap['compiler_commit'] == profile['compiler_commit']
            and cap['compiler_sha256'] == profile['compiler_image_sha256']
            and cap['runtime_image_order'] == profile['rea_runtime_image_order']
            and md['rea_verify_image_order'] == profile['rea_runtime_image_order'],
            'complete REA capability domain differs')
    require(set(cap['emitted_or_lowered']) == set(profile['rea_capability_order'])
            and cap['source_inputs'] == profile['rea_capability_sources'],
            'REA capability source or product domain differs')
    for name, expected in cap['source_inputs'].items():
        pinned(root / name, expected)

    def native(manifest_name, manifest_sha256, source_name, source_identity):
        path = owned(build_root, manifest_name)
        raw = read(path)
        require(hashlib.sha256(raw).hexdigest() == manifest_sha256,
                'REA constructor manifest identity differs')
        metadata = json.loads(raw)
        source_raw = pinned(root / source_name, source_identity)
        require(metadata['schema'] == 'hepta.runtime.native-module.v1'
                and metadata['standalone'] is None
                and metadata['buffer_profile'] == 'history.v1'
                and metadata['compiler_commit'] == profile['compiler_commit']
                and metadata['compiler_sha256'] == profile['compiler_image_sha256']
                and metadata['source_sha256'] == hashlib.sha256(source_raw).hexdigest(),
                'REA actual constructor compiler/source/profile differs')
        source_path = owned(build_root, path.parent / metadata['source'])
        image_path = owned(build_root, path.parent / metadata['image'])
        require(read(source_path) == source_raw, 'REA copied constructor source differs')
        image = read(image_path)
        require(hashlib.sha256(image).hexdigest() == metadata['image_sha256'],
                'REA constructor native image differs')
        for item, data in ((path, raw), (source_path, source_raw), (image_path, image)):
            input_pins[str(item)] = pin(data)
        return metadata, image, path

    def construction(row, path, request, expected_result, workspace_bytes):
        receipt = row['actual_native_construction']
        require(receipt['schema'] == 'hepta.runtime.rea-verify-actual-native-construction.v1'
                and receipt['native_executed'] is True and receipt['code'] == len(expected_result)
                and receipt['manifest'] == str(path)
                and receipt['manifest_sha256'] == hashlib.sha256(read(path)).hexdigest()
                and receipt['original_reference_executed'] is False,
                'actual REA construction receipt differs')
        for key in ('input_guard_unchanged', 'output_guard_unchanged',
                    'workspace_guard_unchanged', 'unused_output_tail_unchanged'):
            require(receipt[key] is True, 'REA native construction borrowed boundary differs')
        directory = Path(row['image']).parent
        require(set(receipt['full_streams']) == {'input.bin', 'output.bin', 'workspace.bin'},
                'complete native REA capture domain differs')
        captured = {}
        for name, expected in receipt['full_streams'].items():
            stream = owned(build_root, directory / name)
            captured[name] = pinned(stream, expected)
            input_pins[str(stream)] = pin(captured[name])
        require(captured['input.bin'] == request
                and len(captured['output.bin']) == 1 << 20
                and captured['output.bin'][:len(expected_result)] == expected_result
                and captured['output.bin'][len(expected_result):] == b'\xa5' * ((1 << 20) - len(expected_result))
                and len(captured['workspace.bin']) == workspace_bytes,
                'complete real REA constructor input/output/workspace differs')
        receipt_path = owned(build_root, directory / 'native-return.json')
        receipt_raw = read(receipt_path)
        require(json.loads(receipt_raw) == receipt, 'actual saved REA native return differs')
        input_pins[str(receipt_path)] = pin(receipt_raw)

    for name in profile['rea_capability_order']:
        row = cap['emitted_or_lowered'][name]
        expected = profile['rea_capabilities'][name]
        path = owned(build_root, row['image'])
        data = pinned(path, expected['image_identity'])
        require(row['kind'] == expected['kind']
                and dict(bytes=row['image_bytes'], sha256=row['image_sha256']) == pin(data)
                and row['compiler_commit'] == profile['compiler_commit']
                and row['compiler_sha256'] == profile['compiler_image_sha256']
                and row['construction_assembler_used'] is False
                and row['reference_executed'] is False,
                'REA actual runtime image identity or construction differs')
        if expected['kind'] == 'mechanical-emitted-by-hia':
            require(row['source'] == expected['source']
                    and row['source_sha256'] == expected['source_identity']['sha256']
                    and row['entries'] == expected['entries'],
                    'REA mechanical source or entry offsets differ')
            metadata, constructor, manifest = native(row['emitter_manifest'], row['emitter_manifest_sha256'],
                                                     expected['source'], expected['source_identity'])
            require(row['emitter_image_sha256'] == hashlib.sha256(constructor).hexdigest(),
                    'REA real emitter image differs')
            header = bytes.fromhex(expected['header_hex'])
            require(len(header) == row['header_bytes'], 'REA emission header extent differs')
            frame = header + data
            require(pin(frame) == row['emitted_frame'], 'REA complete emitted frame identity differs')
            frame_path = owned(build_root, path.parent / 'emitted-frame.bin')
            require(read(frame_path) == frame, 'REA saved emitted frame differs')
            input_pins[str(frame_path)] = pin(frame)
            construction(row, manifest, bytes.fromhex(expected['request_hex']), frame, 0)
        else:
            require(name == 'rea_sha' and expected['kind'] == 'hia-source-with-explicit-hia-lowering',
                    'unknown REA native construction kind')
            base_metadata, base, base_manifest = native(row['base_manifest'], row['base_manifest_sha256'],
                                                        expected['base_source'], expected['base_source_identity'])
            stage_metadata, stage, stage_manifest = native(row['stage_manifest'], row['stage_manifest_sha256'],
                                                           expected['stage_source'], expected['stage_source_identity'])
            require(pin(base) == expected['base_image_identity']
                    and row['base_source_sha256'] == base_metadata['source_sha256']
                    and row['base_image_sha256'] == hashlib.sha256(base).hexdigest()
                    and row['stage_source_sha256'] == stage_metadata['source_sha256']
                    and row['stage_image_sha256'] == hashlib.sha256(stage).hexdigest(),
                    'REA explicit HIA SHA source/lowering identity differs')
            request = b'HRSHST01' + struct.pack('<Q', len(base)) + base
            construction(row, stage_manifest, request, data, 65536)
        images[name] = path
        input_pins[str(path)] = pin(data)
    manifest_path = owned(build_root, Path(cap['emitted_or_lowered']['rea_body']['image']).parent.parent / 'manifest.json')
    manifest_raw = read(manifest_path)
    require(json.loads(manifest_raw) == cap, 'REA actual capability build manifest differs')
    input_pins[str(manifest_path)] = pin(manifest_raw)
    return dict(runtime_hia_images=1, runtime_mechanical_images=3, runtime_total_images=4,
                runtime_image_order=profile['rea_runtime_image_order'],
                all_actual_native_construction_streams_admitted=True,
                original_reference_execution_used=False)


def admit_build(source, manifest):
    global _SEQUENCE
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0,
            'combined259 observations require isolated Python with assertions enabled')
    root, manifest = Path(source).resolve(strict=True), Path(manifest).resolve(strict=True)
    profile_raw = read(root / PROFILE)
    require(len(profile_raw) == PROFILE_BYTES and hashlib.sha256(profile_raw).hexdigest() == PROFILE_SHA256,
            'fixed combined259 graph authority differs')
    profile = json.loads(profile_raw)
    require(profile['schema'] == 'hepta.runtime.rea-verify.qualification-graph.v1', 'graph authority schema differs')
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
    reproduction_path = owned(build_root, md['combined_author_reproduction']['path'])
    reproduction_raw = pinned(reproduction_path, md['combined_author_reproduction'])
    reproduction = json.loads(reproduction_raw)
    previous_source = owned(build_root, reproduction['previous_source'])
    source_generation = admit_source_generation(root, profile, previous_source)
    require(md['manifest_path'] == str(manifest), 'manifest execution origin differs')
    require(md['physical_images'] == 173 and md['runtime_hia_images'] == 271
            and len(md['members']) == 165 and md['private_slots'] == 109
            and md['runtime_mechanical_images'] == 3 and md['runtime_total_images'] == 274
            and md['source_unregistered_route_count'] == 113,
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
            and md['private_work_high'] == 15168 and md['private_output_high'] == 15176
            and md['rea_verify_wake_fd_offset'] == 15184
            and md['rea_verify_node_active_offset'] == 3896
            and md['rea_verify_node_storage_offset'] == 3904
            and md['rea_verify_owned_storage_bytes'] == 4096,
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
    rea_capabilities = admit_rea_capabilities(root, profile, md, build_root, images, input_pins)
    physical = {}
    for slot, name in enumerate(profile['tables']['extra']):
        if name is not None:
            physical.setdefault(images[name], []).append('grow_image_' + str(slot))
    physical.setdefault(images['bellman_port'], []).append('grow_image_57')
    for name in profile['rea_capability_order']:
        physical.setdefault(images[name], []).append('rea_capability_' + name)
    for row in profile['members']:
        physical.setdefault(images[row['name']], []).append('member_' + row['name'])
    require(len(physical) == 173, 'complete actual physical image inventory differs')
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
    linker_path = owned(build_root, md['link']['manifest'])
    linker_raw = read(linker_path)
    require(hashlib.sha256(linker_raw).hexdigest() == md['link']['manifest_sha256'],
            'actual original HIA linker manifest identity differs')
    linker = json.loads(linker_raw)
    require(linker['schema'] == 'hepta.runtime.native-module.v1' and linker['standalone'] is None
            and linker['compiler_commit'] == profile['compiler_commit']
            and linker['compiler_sha256'] == profile['compiler_image_sha256']
            and linker['source_sha256'] == '66063b0e8d9b244a8ccec27a31554fe8e77f309ac1fc981286e63befa7559cef'
            and linker['image_sha256'] == '677887fed3cfd797315b0fb0049c843990642a99ce49935bf4ec3fefd5f78d3b'
            and md['link']['fresh_compile'] is True and md['link']['pinned_linker_source_unchanged'] is True
            and md['link']['actual_return'] == len(prefix), 'original HIA linker compilation differs')
    linker_source = owned(build_root, linker_path.parent / linker['source'])
    linker_image = owned(build_root, linker_path.parent / linker['image'])
    for path, expected in (
        (linker_source, dict(bytes=95933, sha256=linker['source_sha256'])),
        (linker_image, dict(bytes=149771, sha256=linker['image_sha256'])),
    ):
        input_pins[str(path)] = pin(pinned(path, expected))
    input_pins[str(linker_path)] = pin(linker_raw)
    linked_sections = require_complete_linked_prefix(object_raw, text, symbols, prefix)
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
        ('runtime_rea_verify_images', profile['rea_runtime_image_order']),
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
    require(authored['schema'] == 'hepta.runtime.rea-verify-source-reproduction.v1'
            and authored['status'] == 'PASS' and authored['all_installed_product_bytes_equal'] is True
            and authored['source_before_after_equal'] is True and authored['original_source_views_verified'] is True
            and authored['native_product_count'] == 12 and len(authored['native_authors']) == 6
            and authored['generation']['generation'] == profile['source_generation'],
            'complete normal product source reproduction differs')
    prior_reproduction = authored['previous_author_reproduction']
    prior_raw = pinned(owned(build_root, prior_reproduction['path']), prior_reproduction)
    prior = json.loads(prior_raw)
    require(prior['status'] == 'PASS' and prior['all_installed_product_bytes_equal'] is True
            and prior['source_before_after_equal'] is True and prior['original_source_views_verified'] is True,
            'unchanged predecessor author reproduction differs')
    require(reproduction_path == owned(build_root, reproduction['path'])
            and read(reproduction_path) == reproduction_raw,
            'current source reproduction identity changed')
    for filename, expected in input_pins.items():
        pinned(filename, expected)
    require(read(manifest) == raw and read(binary) == elf and read(root / PROFILE) == profile_raw,
            'actual product changed during complete graph admission')
    require(builder.source_check(root) == binding, 'complete source changed during graph admission')
    require(admit_source_generation(root, profile, previous_source) == source_generation,
            'read repair source generation changed during graph admission')
    receipt = dict(schema='hepta.runtime.rea-verify.actual-build-admission.v1', status='PASS',
                   source_root=str(root), source_binding_sha256=binding['manifest_sha256'],
                   source_count=len(binding['files']), graph_profile=pin(profile_raw), manifest=pin(raw),
                   source_generation=source_generation, rea_capabilities=rea_capabilities,
                   elf=pin(elf), elf_path=str(binary), load_segments=segments,
                   complete_physical_image_layout=physical_evidence,
                   complete_original_hia_linked_prefix_equal=True,
                   actual_mechanical_allocated_sections=linked_sections,
                   complete_native_pack_input_output_equal=True, object_derived_patch_count=len(patches),
                   nested_original_catalog_offset=retained_at,
                   direct_members=165, physical_images=173, runtime_hia_images=271, descriptor_slots=109,
                   runtime_mechanical_images=3, runtime_total_images=274,
                   member_source_sha256=member_sources, actual_build_inputs=input_pins,
                   complete_original_1539_and_615_source_checks=True,
                   historical_native_pass_transferred=False, native_public_calls_executed=False)
    if os.environ.get('HIA_REA_VERIFY_ADMISSION_DIR'):
        folder = Path(os.environ['HIA_REA_VERIFY_ADMISSION_DIR']).resolve(strict=True)
        _SEQUENCE += 1
        with (folder / f'{os.getpid()}-{_SEQUENCE}.json').open('x') as stream:
            json.dump(receipt, stream, sort_keys=True, indent=2)
            stream.write('\n')
    return receipt
