"""Admit the complete actual public271 product for independently named gates.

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

PROFILE = 'authoring/rea_verify_admission/GRAPH.json'
PROFILE_BYTES = 105543
PROFILE_SHA256 = '0bec23aa1be18e06494448df113b0bed8f443d1069754a5a3866fd74c9e14321'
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


def admit_source_generation(root, profile):
    """Bind the fixed read repair to the unchanged original graph authority.

    The graph describes the complete predecessor source. The read fallback
    repair has one changed graph input and already carries a complete exact
    inverse. Admit that independently pinned transition before checking the
    actual new object, native images and packed ELF below.
    """
    name = 'scripts/runtime_mcp_task_ssh.S'
    delta_path = 'authoring/runtime_read_fallback_v1/DELTA.json'
    delta_pin = dict(bytes=7741, sha256='088c29bec51f6917c89f186a97c005258f3c2d4c85f9153bc642aecd2eecd663')
    delta_raw = pinned(root / delta_path, delta_pin)
    delta = json.loads(delta_raw)
    require(delta['schema'] == 'hepta.runtime.read-fallback-restore-author.v1'
            and [row['path'] for row in delta['products']] == [name, 'authoring/public_filebytes_combined_v1/rebuild_all.py']
            and [len(row['edits']) for row in delta['products']] == [3, 2],
            'complete original read repair authority differs')
    row = delta['products'][0]

    def identity(raw):
        return dict(**pin(raw), git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())

    def exact_identity(raw, expected):
        require(identity(raw) == {k: expected[k] for k in ('bytes', 'sha256', 'git_blob')}
                and expected.get('mode', '100644') == '100644',
                'complete read repair transition identity differs')

    require(profile['source_inputs'][name] == {k: row['input'][k] for k in ('bytes', 'sha256', 'git_blob')},
            'read repair does not descend from the original graph source')
    observed = {}
    for source_name, expected in profile['source_inputs'].items():
        if source_name != name:
            observed[source_name] = pin(pinned(root / source_name, expected))
            continue
        path = root / name
        raw = pinned(path, row['output'])
        require(stat.S_IMODE(path.stat().st_mode) == 0o644 and path.stat().st_nlink == 1,
                'read repair requires its unique regular source mode')
        observed[source_name] = pin(raw)
        exact_identity(raw, row['output'])
        text = raw.decode('utf-8')
        for edit in reversed(row['edits']):
            exact_identity(text.encode('utf-8'), edit['after_identity'])
            at, after = edit['offset'], edit['after']
            require(type(at) is int and at >= 0 and after
                    and text[at:at + len(after)] == after,
                    'complete read repair inverse slice differs')
            text = text[:at] + edit['before'] + text[at + len(after):]
            exact_identity(text.encode('utf-8'), edit['before_identity'])
        original = text.encode('utf-8')
        exact_identity(original, row['input'])
        exact_identity(original, expected)
        for edit in row['edits']:
            exact_identity(text.encode('utf-8'), edit['before_identity'])
            at, before = edit['offset'], edit['before']
            require(before and text.count(before) == 1 and text.index(before) == at,
                    'read repair forward anchor differs')
            text = text[:at] + edit['after'] + text[at + len(before):]
            exact_identity(text.encode('utf-8'), edit['after_identity'])
        require(text.encode('utf-8') == raw, 'complete read repair forward bytes differ')
    require(read(root / delta_path) == delta_raw
            and all(pin(read(root / key)) == value for key, value in observed.items()),
            'graph source changed during read repair admission')
    return dict(schema='hepta.runtime.public271.read-repair-source-admission.v1',
                repair_recipe=delta_pin, changed_graph_inputs=[name],
                original_source=profile['source_inputs'][name], current_source=observed[name],
                complete_original_source_inverse=True, all_other_graph_inputs_unchanged=True,
                source_input_count=len(observed), original_graph_authority_changed=False,
                native_execution_inferred=False)


def admit_rea_source(root, profile):
    """Admit the exact new source transition without changing any old authority."""
    old_path = 'authoring/runtime_combined259_qualification_v1/GRAPH.json'
    old_raw = pinned(root / old_path, dict(bytes=69973,
        sha256='9510d1a7f0cea5fd765352f0005bef1f31668e8e3390b0857edfe0139ca37ae7'))
    old = json.loads(old_raw)
    pinned(root / 'scripts/hia_combined259_admission.py', dict(bytes=34931,
        sha256='d51e6616a74a030a61f880dc58ac6bf0f05e62d3867e7c4b42d7475e7cece45e'))
    current = profile['members']
    extra_names = ['rea_verify_params', 'rea_verify_gateway', 'rea_verify_roots']
    require(len(current) == 157 and len({r['name'] for r in current}) == 157
            and [r['name'] for r in current[-8:-5]] == extra_names,
            'complete new direct-member domain differs')
    retained = [r for r in current if r['name'] not in extra_names]
    for before, after in zip(old['members'], retained, strict=True):
        if before['name'] == 'mcp':
            require(after['name'] == 'mcp' and after['source'] == 'native/public_rea_verify_frontend.hepta'
                    and after['buffer_profile'] == before['buffer_profile'], 'new frontend generation differs')
        else:
            require(after == before, 'retained direct HIA source identity differs: ' + before['name'])
    require(profile['tables']['extra'][:105] == old['tables']['extra']
            and profile['tables']['extra'][105:] == [*extra_names, None]
            and all(profile['tables'][name] == old['tables'][name] for name in ('config', 'view', 'fence')),
            'complete retained descriptor domains changed')
    observer_domain = profile['observer_source_domain']
    require(observer_domain['complete_business_observers'] == 17
            and observer_domain['current_native_restore_observers'] == 1
            and observer_domain['total_derived_observers'] == 18
            and len(observer_domain['paths']) == len(set(observer_domain['paths'])) == 18
            and 'tests/hia_native/public271_read_fallback_restore.py' in observer_domain['paths']
            and set(observer_domain['paths']) <= set(profile['source_inputs'])
            and observer_domain['old_bitmap_offsets'] == [14912, 14920]
            and observer_domain['current_bitmap_offsets'] == [16128, 16136],
            'complete derived current observer source domain differs')
    pinned(root / observer_domain['original_restore_source'], observer_domain['original_restore_identity'])
    authority = profile['rea']['integration']
    integration_raw = pinned(root / authority['path'], authority['identity'])
    integration = json.loads(integration_raw)
    baseline_raw = pinned(root / authority['original_binding_path'], authority['original_binding'])
    baseline = json.loads(baseline_raw)
    require(integration['parent'] == 'c72f73873fcd82c44f9240b3dae2edc6fe4cbcae'
            and integration['original_binding'] == pin(baseline_raw)
            and len(baseline['sources']) == 1742, 'complete fixed pre-REA source domain differs')
    changes = integration['changes']
    require(type(changes) is dict and set(changes) == set(authority['changed_sources']),
            'new mechanical integration transition domain differs')
    observations = {}
    for name, change in changes.items():
        require(name in baseline['sources'], 'new integration is not a transition of a prior source')
        raw = pinned(root / name, change['after'])
        text = raw.decode('utf-8')
        for edit in reversed(change['edits']):
            at, added, removed = edit['offset'], edit['new'], edit['old']
            require(type(at) is int and at >= 0 and type(added) is str and type(removed) is str
                    and text[at:at + len(added)] == added, 'complete REA source inverse differs: ' + name)
            text = text[:at] + removed + text[at + len(added):]
        original = text.encode('utf-8')
        require(pin(original) == baseline['sources'][name], 'complete prior source bytes differ: ' + name)
        for edit in change['edits']:
            at, removed, added = edit['offset'], edit['old'], edit['new']
            require(text[at:at + len(removed)] == removed, 'complete REA source forward slice differs')
            text = text[:at] + added + text[at + len(removed):]
        require(text.encode('utf-8') == raw, 'complete current source replay differs')
        observations[name] = pin(raw)
    for name, expected in old['source_inputs'].items():
        if name == 'scripts/runtime_mcp_task_ssh.S':
            require(profile['source_inputs'][name] == expected, 'retained read-repair preimage differs')
        elif name in changes:
            require(baseline['sources'][name] == {k: expected[k] for k in ('bytes', 'sha256')}
                    and {k: profile['source_inputs'][name][k] for k in ('bytes', 'sha256')} == changes[name]['after'],
                    'REA transition does not descend from original graph input: ' + name)
        else:
            require(profile['source_inputs'][name] == expected, 'unchanged graph authority differs: ' + name)
    require(all(pin(read(root / n)) == p for n, p in observations.items())
            and read(root / authority['path']) == integration_raw
            and read(root / authority['original_binding_path']) == baseline_raw
            and read(root / old_path) == old_raw, 'REA source transition changed during admission')
    return dict(schema='hepta.runtime.public271.rea-source-transition.v1',
                predecessor_graph=pin(old_raw), original_binding=pin(baseline_raw),
                integration=pin(integration_raw), changed_sources=observations,
                retained_direct_members=153, replaced_frontends=1, added_direct_members=3,
                complete_prior_source_inverse=True, complete_current_source_replay=True,
                old_descriptor_slots_unchanged=105, old_graph_authority_changed=False,
                native_execution_inferred=False)


def admit_rea_core(root, build_root, manifest, md, profile, direct_images, input_pins):
    """Bind all 13 actual table inputs and the three HIA-emitted frames."""
    rea = md['rea_verify_dependency']
    roles = ['owner', 'descriptor', 'flow', 'verify', 'canonical', 'sha', 'js', 'number',
             'finish', 'unique', 'span_number', 'error', 'file']
    require(rea['schema'] == 'hepta.runtime.public-rea-verify.core-construction.v1'
            and rea['compiler_commit'] == profile['compiler_commit']
            and rea['compiler_sha256'] == profile['compiler_image_sha256']
            and rea['table_roles'] == roles == profile['rea']['table_roles']
            and rea['additional_runtime_hia_images'] == 9 and rea['additional_native_owner_images'] == 2
            and rea['shared_existing_numeric_images'] == ['value', 'wide_value'],
            'complete REA construction generation differs')
    for key in ('public_route_qualified', 'whole_runtime_qualified', 'runtime_python_required',
                'assembler_used_in_product_construction'):
        require(rea[key] is False, 'component construction cannot substitute for a public qualification')
    require(md['rea_verify_gateway_slot'] == 106 and md['rea_verify_body_slot'] == 108
            and md['rea_verify_frontend_selector'] == 24 and md['rea_verify_public_qualified'] is False,
            'REA public route identity or qualification scope differs')
    core_path = owned(build_root, manifest.parent / 'REA_VERIFY_CORE.json')
    core_raw = read(core_path)
    require(json.loads(core_raw) == rea, 'actual complete REA core receipt differs')
    input_pins[str(core_path)] = pin(core_raw)
    expected_modules = profile['rea']['core_sources']
    require(set(rea['modules']) == set(expected_modules) and len(expected_modules) == 14,
            'complete REA compiler input domain differs')
    modules, module_images = {}, {}
    for role, expected in expected_modules.items():
        row = rea['modules'][role]
        require(row['source'] == expected['source'], 'REA component source role differs')
        source_raw = pinned(root / expected['source'], expected['identity'])
        require(row['source_sha256'] == pin(source_raw)['sha256'], 'REA component source identity differs')
        path = owned(build_root, row['manifest'])
        raw = read(path)
        require(pin(raw)['sha256'] == row['manifest_sha256'], 'actual REA module manifest differs')
        data = json.loads(raw)
        require(data['schema'] == 'hepta.runtime.native-module.v1' and data.get('standalone') is None
                and data.get('buffer_profile', 'standard') == expected['buffer_profile']
                and data['compiler_commit'] == profile['compiler_commit']
                and data['compiler_sha256'] == profile['compiler_image_sha256']
                and data['source_sha256'] == row['source_sha256'], 'REA module compiler or profile differs')
        copied = owned(build_root, path.parent / data['source'])
        require(read(copied) == source_raw, 'REA complete copied source differs')
        image = owned(build_root, path.parent / data['image'])
        require(image == owned(build_root, row['image']), 'REA actual image path differs')
        raw_image = pinned(image, dict(bytes=row['image_bytes'], sha256=row['image_sha256']))
        require(data['image_sha256'] == row['image_sha256'], 'REA module image identity differs')
        for p, raw_input in ((path, raw), (copied, source_raw), (image, raw_image)):
            input_pins[str(p)] = pin(raw_input)
        modules[role], module_images[role] = row, image
    require(module_images['number'] == direct_images['value']
            and module_images['span_number'] == direct_images['wide_value'],
            'existing numeric modules must retain their actual shared physical owners')
    composition_path = root / 'native/public_rea_verify_engine_packer_composition.json'
    composition_raw = pinned(composition_path, profile['rea']['owner_composition'])
    composition = json.loads(composition_raw)
    require(composition['roles'] == ['create', 'step', 'state', 'result', 'read_text', 'destroy']
            and len(composition['entries']) == 6 and len(set(composition['entries'])) == 6
            and all(type(v) is int and 0 <= v < composition['flat']['bytes'] for v in composition['entries']),
            'complete HIA owner export domain differs')
    owner_header = struct.pack('<' + 'Q' * (5 + len(composition['entries'])),
        int.from_bytes(b'HRRVPK01', 'little'), 1, composition['header_bytes'],
        composition['flat']['bytes'], *composition['entries'], 0)
    require(len(owner_header) == composition['header_bytes'], 'HIA owner frame header extent differs')
    base = read(module_images['sha_base'])
    require(pin(base) == dict(bytes=72900,
        sha256='6bd1286795ebad907ea49ece9992613680046f963e37582c61e3a2b0efba5bff'),
        'retained original SHA input image differs')
    requests = {'owner': b'HRRVPQ01' + struct.pack('<QQ', 1, 0),
                'descriptor': b'HREAPQ01' + struct.pack('<QQ', 1, 0),
                'sha': b'HRSHST01' + struct.pack('<Q', len(base)) + base}
    emitters = {'owner': 'owner_packer', 'descriptor': 'descriptor_packer', 'sha': 'sha_lowering'}
    emitted = {}
    for role in ('owner', 'descriptor', 'sha'):
        row = rea[role]
        require(row['emitter'] == modules[emitters[role]] and row['runtime_python_required'] is False
                and row['assembler_used_in_construction'] is False,
                'actual HIA emitter ownership differs: ' + role)
        image = owned(build_root, row['image'])
        data = pinned(image, dict(bytes=row['image_bytes'], sha256=row['image_sha256']))
        frame_path = owned(build_root, image.parent / 'emitted-frame.bin')
        frame = pinned(frame_path, dict(bytes=row['emitted_frame_bytes'], sha256=row['emitted_frame_sha256']))
        request_path = owned(build_root, image.parent / 'input.bin')
        request = read(request_path)
        require(request == requests[role] and pin(request)['sha256'] == row['request_sha256'],
                'complete native emitter input differs: ' + role)
        if role == 'owner':
            require(frame == owner_header + data and pin(data) == composition['flat']
                    and row['roles'] == composition['roles'] and row['entries'] == composition['entries']
                    and row['composition_sha256'] == pin(composition_raw)['sha256'],
                    'complete actual HIA owner frame differs')
        elif role == 'descriptor':
            require(pin(frame) == dict(bytes=2115,
                sha256='04398f038a64471a5b6dad3774ba03f469c5d8a3e41a4f8191d5c60dc7a8ea68')
                    and frame == b'HREAPK01' + struct.pack('<7Q', 2115, 2051, 0, 154, 1744, 1831, 0) + data
                    and row['roles'] == ['create', 'step', 'take', 'destroy']
                    and row['entries'] == [0, 154, 1744, 1831], 'complete retained descriptor owner frame differs')
        else:
            require(data == frame and pin(data)['sha256'] ==
                '4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b',
                'complete actual retained SHA lowering differs')
        for p, raw_input in ((image, data), (frame_path, frame), (request_path, request)):
            input_pins[str(p)] = pin(raw_input)
        emitted[role] = image
    images = {role: emitted[role] if role in emitted else module_images[role] for role in roles}
    require(rea['table_images'] == [str(images[role]) for role in roles]
            and len(set(images.values())) == 13, 'complete physical REA table order differs')
    input_pins[str(composition_path)] = pin(composition_raw)
    return {'rea_verify_' + role: image for role, image in images.items()}, dict(
        table_roles=roles, table_images=[str(images[role]) for role in roles],
        complete_native_compile_modules=14, shared_existing_numeric_images=2,
        complete_native_emitted_frames=3, additional_physical_images=11,
        additional_runtime_hia_images=9, additional_native_owner_images=2,
        complete_native_inputs_outputs_equal=True, public_route_qualified=False)


def admit_rea_layout(root, profile):
    """Prove fixed storage domains, including the body owner's separate lifetime."""
    def equates(name):
        values = {}
        for line in read(root / name).decode('utf-8').splitlines():
            stripped = line.split('/*', 1)[0].strip()
            if not stripped.startswith('.equ '):
                continue
            key, value = (s.strip() for s in stripped[5:].split(',', 1))
            try:
                values[key] = int(value, 0)
            except ValueError:
                continue
        return values
    engine = equates('scripts/runtime_mcp_extra_engine.S')
    tasks = equates('scripts/runtime_mcp_task_rea_verify.S')
    worker = equates('scripts/runtime_rea_verify_worker.S')
    owner = equates('scripts/rea_public_verify_engine.S')
    pump = equates('scripts/runtime_mcp_task_storage.S')
    require({k: engine[k] for k in ('RG_SLOTS', 'RG_ENGINE', 'RG_TABLE', 'RG_WORK_HIGH',
            'RG_OUTPUT_HIGH', 'RG_REA_COOPERATIVE')} == dict(RG_SLOTS=109, RG_ENGINE=16384,
            RG_TABLE=8192, RG_WORK_HIGH=16128, RG_OUTPUT_HIGH=16136, RG_REA_COOPERATIVE=15168),
            'new descriptor storage, bitmap or cooperative input layout differs')
    require({k: tasks[k] for k in ('PN_RV_ACTIVE', 'PN_RV_STORAGE', 'PRV_WORK', 'PRV_MASK')} ==
            dict(PN_RV_ACTIVE=3888, PN_RV_STORAGE=3896, PRV_WORK=1 << (106 - 64),
                 PRV_MASK=(1 << (106 - 64)) | (1 << (108 - 64))),
            'request-owned REA fields or body ownership work mask differs')
    require({k: worker[k] for k in ('RRV_WAKE', 'RRV_WORKERS', 'RRV_WORKER_COUNT', 'RRV_STACK')} ==
            dict(RRV_WAKE=15176, RRV_WORKERS=15184, RRV_WORKER_COUNT=15192, RRV_STACK=65536),
            'complete actual I/O worker ownership storage differs')
    require({k: owner[k] for k in ('CTX_SIZE', 'C_DESCRIPTOR_PENDING', 'C_PUBLIC_WORKER', 'C_PUBLIC_ENGINE', 'C_TABLE')} ==
            dict(CTX_SIZE=303104, C_DESCRIPTOR_PENDING=312, C_PUBLIC_WORKER=320, C_PUBLIC_ENGINE=328, C_TABLE=512),
            'fixed native owner extent or actual worker/private fields differ')
    require(pump['PM_POLL'] == 768 and pump['PM_PENDING'] == 816
            and max(v for k, v in pump.items() if k.startswith('PN_')) == 3880,
            'original pump or request field domains changed')
    require(8192 + 109 * 64 == 15168 and 15168 + 8 <= 16128 and 16136 + 8 <= 16384
            and 3896 + 8 <= 4096 and tasks['PRV_WORK'] & (1 << (108 - 64)) == 0,
            'REA descriptor, cooperative flag, bitmaps or original node storage overlap')
    require(15168 + 8 == 15176 and 15192 + 8 <= 16128
            and 328 + 8 <= 512 < 303104 and 768 + 6 * 8 == 816
            and 3880 + 8 == 3888, 'worker, native context, poll or prior request storage overlaps')
    return dict(engine_bytes=16384, node_bytes=4096, descriptor_base=8192, descriptor_slots=109,
        descriptor_end=15168, cooperative_offset=15168, work_high=16128, output_high=16136,
        active_offset=3888, storage_offset=3896, request_side_storage_bytes=4096,
        worker_eventfd_offset=15176, worker_list_offset=15184, worker_count_offset=15192,
        worker_stack_bytes=65536, owner_context_bytes=303104,
        owner_descriptor_pending_offset=312, owner_worker_offset=320, owner_engine_offset=328,
        poll_base=768, poll_count=6, original_pending_offset=816,
        body_slot108_has_work_allocation_bit=False, original_node_extent_unchanged=True)


def admit_rea_reproduction(build_root, manifest, md, input_pins):
    row = md['combined_author_reproduction']
    path = owned(build_root, row['path'])
    raw = pinned(path, row)
    value = json.loads(raw)
    require(value['schema'] == 'hepta.runtime.public-rea-verify.source-reproduction.v1'
            and value['status'] == 'PASS' and value['parent'] == 'c72f73873fcd82c44f9240b3dae2edc6fe4cbcae'
            and value['source_before_after_equal'] is True and value['prior_source_files'] == 1742
            and value['prior_original_products'] == 27 and value['prior_author_unchanged'] is True
            and value['original_readers_unchanged'] is True and value['native_executed'] is False
            and value['whole_runtime_qualified'] is False, 'complete prior and current source reproduction differs')
    prior_path = owned(build_root, manifest.parent / 'rea-prior-source-reproduction/REPRODUCTION.json')
    prior_raw = read(prior_path)
    prior = json.loads(prior_raw)
    require(prior['status'] == 'PASS' and prior['product_count'] == 27
            and prior['all_installed_product_bytes_equal'] is True
            and prior['source_before_after_equal'] is True and prior['original_source_views_verified'] is True,
            'complete original 27-product source reproduction differs')
    require([r['label'] for r in value['processes']] == ['rea-prior-source-author'] +
            ['rea-author-' + n for n in ('flow', 'error', 'engine_packer', 'params', 'roots', 'gateway', 'frontend')],
            'complete original and new author execution domain differs')
    for process in value['processes']:
        require(process['returncode'] == 0 and process['stderr']['bytes'] == 0
                and process['new_aggregate_timeout'] is False, 'actual source author did not complete')
        for stream in ('stdout', 'stderr'):
            p = owned(build_root, manifest.parent / (process['label'] + '.' + stream))
            input_pins[str(p)] = pin(pinned(p, process[stream]))
    input_pins[str(path)], input_pins[str(prior_path)] = pin(raw), pin(prior_raw)
    return dict(current=pin(raw), complete_prior=pin(prior_raw), complete_prior_products=27,
                complete_new_hia_authors=7, original_readers_unchanged=True)


def admit_build(source, manifest):
    global _SEQUENCE
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0,
            'public271 observations require isolated Python with assertions enabled')
    root, manifest = Path(source).resolve(strict=True), Path(manifest).resolve(strict=True)
    profile_raw = read(root / PROFILE)
    require(len(profile_raw) == PROFILE_BYTES and hashlib.sha256(profile_raw).hexdigest() == PROFILE_SHA256,
            'fixed public271 graph authority differs')
    profile = json.loads(profile_raw)
    require(profile['schema'] == 'hepta.runtime.public271.qualification-graph.v1', 'graph authority schema differs')
    rea_source = admit_rea_source(root, profile)
    source_generation = admit_source_generation(root, profile)
    rea_layout = admit_rea_layout(root, profile)
    # Load the ordinary current source checker. It runs both complete original
    # 1539/615 source checks before admitting the new physical source inventory.
    sys.path.insert(0, str(root / 'scripts'))
    spec = importlib.util.spec_from_file_location('_public271_current_builder', root / 'scripts/public_nine_build.py')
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
    require(md['physical_images'] == 172 and md['runtime_hia_images'] == 271
            and len(md['members']) == 157 and md['private_slots'] == 109,
            'actual public271 graph extent differs')
    require(md['compiler_commit'] == profile['compiler_commit']
            and md['compiler_image_sha256'] == profile['compiler_image_sha256'], 'actual compiler identity differs')
    for key in ('private_instance_fixture', 'private_task_pump_fixture', 'private_task_pump_trace',
                'private_publication_trace', 'actual_fixture_private_selectors'):
        require(md[key] is False, 'private fixture cannot substitute for the public271 public binary')
    for key in ('extra', 'config', 'view', 'fence'):
        require(md[key + '_table'] == profile['tables'][key], 'complete descriptor table differs: ' + key)
    require(md['file_gateway_slots'] == list(range(98, 105)) and md['file_frontend_selector'] == 23
            and md['file_selection_config_query'] == 20 and md['file_transport_config_queries'] == [17, 19]
            and md['ssh_active_context_offset'] == 504 and md['ssh_shared_process_hub_offsets'] == [224, 232]
            and md['ssh_request_owned_node_span'] == [2592, 3544]
            and md['private_descriptor_base'] == 8192 and md['private_engine_bytes'] == 16384
            and md['private_work_high'] == 16128 and md['private_output_high'] == 16136,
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
    rea_images, rea_core = admit_rea_core(root, build_root, manifest, md, profile, direct_images, input_pins)
    images.update(rea_images)
    physical = {}
    for slot, name in enumerate(profile['tables']['extra']):
        if name is not None:
            physical.setdefault(images[name], []).append('grow_image_' + str(slot))
    physical.setdefault(images['bellman_port'], []).append('grow_image_57')
    for role in profile['rea']['table_roles']:
        physical.setdefault(images['rea_verify_' + role], []).append('rea_verify_' + role)
    for row in profile['members']:
        physical.setdefault(images[row['name']], []).append('member_' + row['name'])
    require(len(physical) == 172, 'complete actual physical image inventory differs')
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
        ('runtime_rea_verify_images', ['rea_verify_' + role for role in profile['rea']['table_roles']]),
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
    rea_reproduction = admit_rea_reproduction(build_root, manifest, md, input_pins)
    for filename, expected in input_pins.items():
        pinned(filename, expected)
    require(read(manifest) == raw and read(binary) == elf and read(root / PROFILE) == profile_raw,
            'actual product changed during complete graph admission')
    require(builder.source_check(root) == binding, 'complete source changed during graph admission')
    require(admit_source_generation(root, profile) == source_generation,
            'read repair source generation changed during graph admission')
    require(admit_rea_source(root, profile) == rea_source and admit_rea_layout(root, profile) == rea_layout,
            'complete REA source transition or fixed ownership layout changed')
    receipt = dict(schema='hepta.runtime.public271.actual-build-admission.v1', status='PASS',
                   source_root=str(root), source_binding_sha256=binding['manifest_sha256'],
                   source_count=len(binding['files']), graph_profile=pin(profile_raw), manifest=pin(raw),
                   source_generation=source_generation, rea_source_transition=rea_source,
                   rea_core_construction=rea_core, rea_ownership_layout=rea_layout,
                   complete_author_reproduction=rea_reproduction,
                   elf=pin(elf), elf_path=str(binary), load_segments=segments,
                   complete_physical_image_layout=physical_evidence,
                   complete_original_hia_linked_prefix_equal=True,
                   actual_mechanical_allocated_sections=linked_sections,
                   complete_native_pack_input_output_equal=True, object_derived_patch_count=len(patches),
                   nested_original_catalog_offset=retained_at,
                   direct_members=157, physical_images=172, runtime_hia_images=271, descriptor_slots=109,
                   member_source_sha256=member_sources, actual_build_inputs=input_pins,
                   complete_original_1539_and_615_source_checks=True,
                   historical_native_pass_transferred=False, native_public_calls_executed=False)
    if os.environ.get('HIA_PUBLIC271_ADMISSION_DIR'):
        folder = Path(os.environ['HIA_PUBLIC271_ADMISSION_DIR']).resolve(strict=True)
        _SEQUENCE += 1
        with (folder / f'{os.getpid()}-{_SEQUENCE}.json').open('x') as stream:
            json.dump(receipt, stream, sort_keys=True, indent=2)
            stream.write('\n')
    return receipt
