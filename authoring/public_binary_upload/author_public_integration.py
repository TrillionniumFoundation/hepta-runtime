#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add the upload edge while retaining the complete public190 source boundary."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def author(root):
    profile = json.loads((HERE / 'PUBLIC_BASE.json').read_bytes())
    base = HERE / 'public_base'
    binding_raw = (base / 'native/runtime_mcp_sources.json').read_bytes()
    assert PIN(binding_raw) == profile['binding'] == dict(bytes=256235, sha256='92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f')
    binding = json.loads(binding_raw)
    assert len(binding['sources']) == 1214 and len(profile['retained_paths']) == 5
    before = {name: (base / name).read_text() for name in profile['retained_paths']}
    for name, text in before.items():
        assert PIN(text.encode()) == binding['sources'][name]
    current = dict(before)
    changes = []

    def edit(path, old, new):
        assert current[path].count(old) == 1, (path, old, current[path].count(old))
        current[path] = current[path].replace(old, new)
        changes.append(dict(path=path, before=old, after=new))

    path = 'scripts/runtime_mcp_extra_engine.S'
    for old, new in [('.equ RG_SLOTS, 94', '.equ RG_SLOTS, 95'),
                     ('.equ RG_WORK_HIGH, 14208', '.equ RG_WORK_HIGH, 14272'),
                     ('.equ RG_OUTPUT_HIGH, 14216', '.equ RG_OUTPUT_HIGH, 14280')]:
        edit(path, old, new)
    old = '    cmp ebp, 69\n    je runtime_grow_binary_write_params_result\n'
    edit(path, old, old + '    cmp ebp, 94\n    je runtime_grow_binary_upload_params_result\n')
    # The upload leaf uses the same closed header/extent protocol.  Preserve
    # every original reader check, selecting only kind 4 and separate labels.
    first = before[path].index('runtime_grow_binary_read_params_result:\n')
    last = before[path].index('/* Qualified binary leaves keep', first)
    reader = before[path][first:last]
    upload = reader.replace('runtime_grow_binary_read_', 'runtime_grow_binary_upload_')
    kind = '    mov rdx, rbp\n    sub rdx, 70\n    cmp [r13 + 16], rdx\n'
    assert upload.count(kind) == 1
    upload = upload.replace(kind, '    cmp qword ptr [r13 + 16], 4\n')
    inverse_reader = upload.replace('    cmp qword ptr [r13 + 16], 4\n', kind)
    inverse_reader = inverse_reader.replace('runtime_grow_binary_upload_', 'runtime_grow_binary_read_')
    assert inverse_reader == reader
    anchor = 'runtime_grow_binary_write_params_result:\n'
    edit(path, anchor, upload + anchor)
    edit(path, 'runtime_grow_target_read_gateway:\n    cmp rsi, 12\n',
         'runtime_grow_target_read_gateway:\n    cmp rsi, 13\n')
    edit(path, 'runtime_grow_target_frontend:\n    cmp rsi, 20\n',
         'runtime_grow_target_frontend:\n    cmp rsi, 21\n')
    old = '    .zero 8 /* 93 REA JSON and profile identity */\n'
    edit(path, old, old + '    .quad 0 /* 94 BinaryUploadParams: closed HIA leaf. */\n')
    old = '    .byte 71, 72, 70, 11, 74, 77, 10, 81, 75, 76, 46, 82, 69\n'
    edit(path, old, old.rstrip() + ', 94\n')
    old = '    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89, 92\n'
    edit(path, old, old.rstrip() + ', 73\n')
    for path in ['scripts/runtime_mcp_transport.S', 'scripts/runtime_mcp_filesystem_fixture.S']:
        edit(path, '.zero 752 /* 94 fixed slots;', '.zero 760 /* 95 fixed slots;')

    path = 'scripts/public_nine_build.py'
    edit(path, 'from public_health_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base',
         'from public_upload_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base')
    edit(path, "    'asm/public_io_ssh.S',", "    'asm/public_upload_ssh.S',")
    for member, old, new in [('mcp', 'public_rea_frontend', 'public_upload_frontend'),
                             ('read_gateway', 'public_io_gateway', 'public_upload_io_gateway'),
                             ('read_wire', 'public_io_wire', 'public_upload_wire'),
                             ('jobs_audit', 'jobs_audit_append', 'jobs_audit_upload_append')]:
        edit(path, "('" + member + "', '" + old + "', 'history.v1')",
             "('" + member + "', '" + new + "', 'history.v1')")
    old = "    ('rea_profiles_value', 'rea_profiles_value', 'history.v1'),\n"
    edit(path, old, old + "    ('binary_upload_params', 'binary_upload_params', 'history.v1'),\n")
    old = "EXTRA.extend(['rea_profiles_gateway','rea_profiles_value'])\n"
    edit(path, old, old + "EXTRA.append('binary_upload_params')\n")
    edit(path, 'len(MEMBERS) != 140', 'len(MEMBERS) != 141')
    edit(path, "'private_slots': 94, 'private_work_high': 14208, 'private_output_high': 14216,",
         "'private_slots': 95, 'private_work_high': 14272, 'private_output_high': 14280,")
    old = "              'rea_profiles_public_route_registered': True, 'rea_profiles_public_route_qualified': False,\n"
    edit(path, old, old + "              'binary_upload_params_slot': 94, 'binary_upload_gateway_slot': 73,\n"
         "              'binary_upload_owned_ssh_slot': 74, 'binary_upload_helper_kind': 5,\n"
         "              'binary_upload_audit_slot': 82, 'binary_upload_public_selector': 21,\n"
         "              'binary_upload_public_route_registered': True, 'binary_upload_public_route_qualified': False,\n")
    for key in ['implemented_tools', 'source_registered_tools']:
        line = next(line for line in current[path].splitlines(keepends=True) if "'" + key + "': [" in line)
        edit(path, line, line.replace("'binary_read',", "'binary_read', 'binary_upload',"))
    edit(path, "'source_registered_route_count': 19,", "'source_registered_route_count': 21,")
    edit(path, "'source_unregistered_route_count': 119,", "'source_unregistered_route_count': 115,")

    path = 'scripts/hia_native_runtime_mcp_build.py'
    for old, new in [('includes 140 direct', 'includes 141 direct'),
                     ('thirty-eight native I/O dependency', 'fifty-four native I/O dependency'),
                     ('public190-rea-profiles-routes', 'public207-upload-routes'),
                     ('len(MEMBERS) == 140 and len(EXTRA) == 94', 'len(MEMBERS) == 141 and len(EXTRA) == 95'),
                     ('md["physical_images"] == 144 and len(md["members"]) == 140 and md["runtime_hia_images"] == 190',
                      'md["physical_images"] == 145 and len(md["members"]) == 141 and md["runtime_hia_images"] == 207'),
                     ('fresh == 140 - len(reuse)', 'fresh == 141 - len(reuse)'),
                     ('physical_images=144, runtime_hia_images=190', 'physical_images=145, runtime_hia_images=207'),
                     ('direct_hia_members=140', 'direct_hia_members=141')]:
        edit(path, old, new)
    old = '"rea_profiles_gateway", "rea_profiles_value"],'
    edit(path, old, '"rea_profiles_gateway", "rea_profiles_value", "binary_upload_params"],')
    old = '            rea_profiles_slots=[92,93], rea_profiles_query=16, rea_profiles_public_qualified=False,\n'
    edit(path, old, old + '            binary_upload_params_slot=94, binary_upload_gateway_slot=73, binary_upload_owned_ssh_slot=74,\n'
         '            binary_upload_helper_kind=5, binary_upload_public_selector=21, binary_upload_public_qualified=False,\n')

    inverse = dict(current)
    for row in reversed(changes):
        assert inverse[row['path']].count(row['after']) == 1, row['path']
        inverse[row['path']] = inverse[row['path']].replace(row['after'], row['before'])
    assert inverse == before
    proof = dict(schema='hepta.runtime.public-upload.integration-author.v1', base_commit=profile['base_commit'],
                 baseline=profile['binding'], changes=changes, complete_original_boundary_inverse_exact=True,
                 source_before={name: PIN(text.encode()) for name, text in before.items()},
                 source_after={name: PIN(text.encode()) for name, text in current.items()},
                 slots=95, direct_hia_images=141, runtime_hia_images=207, physical_images=145,
                 frontend_selector=21, gateway_slot=73, owned_ssh_slot=74, typed_params_slot=94,
                 child_slots=[71,72,70,11,74,77,10,81,75,76,46,82,69,94],
                 original_async_lifecycle_source_unchanged=True,
                 typed_header_carrier_complete_read_inverse=True,
                 public_route_qualified=False, whole_runtime_replaced=False, old_path_removed=False)
    return {name: text.encode() for name, text in current.items()}, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    files, proof = author(args.runtime.resolve(strict=True))
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    path = output / 'native/public_upload_integration_composition.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='AUTHOR_PASS', files=len(files), changes=len(proof['changes']), whole_original_inverse=True)))


if __name__ == '__main__':
    main()
