#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the complete upload source graph after all historical inverses pass."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    sys.path.insert(0, str(root / 'scripts'))
    from public_upload_build import source_paths, verify_base, PREVIOUS_BINDING
    verify_base(root)
    raw = (root / 'authoring/public_binary_upload/public_base/native/runtime_mcp_sources.json').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PREVIOUS_BINDING['sha256']
    value = json.loads(raw)
    assert len(value['sources']) == 1214
    from public_nine_build import BASE, TRANSPORT, BOUNDARIES, FIXTURE_BOUNDARIES, HELPERS, MEMBERS, catalog_source_paths
    paths = set(value['sources']) | set(source_paths(root)) | {
        BASE, TRANSPORT, *BOUNDARIES, *FIXTURE_BOUNDARIES, *HELPERS, *catalog_source_paths(root),
        'native/runtime_mcp_image_packer.hepta', *('native/' + source + '.hepta' for _, source, _ in MEMBERS)}
    sources = {}
    for name in sorted(paths):
        path = root / name
        assert path.is_file() and not path.is_symlink() and path.resolve() == path, name
        data = path.read_bytes()
        sources[name] = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    value['sources'] = sources
    value['current_layout'].update(descriptor_slots=95, direct_hia_members=141, expected_physical_containers=145,
        expected_runtime_hia_images=207, work_high=14272, output_high=14280,
        implemented_route_count=21, source_registered_route_count=21, source_unregistered_route_count=115,
        binary_upload_params_slot=94, binary_upload_gateway_slot=73, binary_upload_owned_ssh_slot=74)
    value['public_binary_upload_extension'] = dict(schema='hepta.runtime.public-upload-source.v1',
        retained_public190_binding=PREVIOUS_BINDING, whole_public190_inverse=True,
        public_selector=21, params_slot=94, gateway_slot=73, owned_ssh_slot=74, audit_slot=82,
        helper_kind=5, runtime_hia_images=207, direct_hia_images=141, physical_images=145, private_slots=95,
        source_registered_route_count=21, public_routes_qualified=False, whole_runtime_replaced=False,
        old_path_removed=False, production_activated=False)
    output = args.output.absolute()
    assert not output.exists()
    output.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
    for name, row in sources.items():
        data = (root / name).read_bytes()
        assert row == dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest()), name
    print(json.dumps(dict(status='FULL_SOURCE_BINDING_PASS', sources=len(sources), bytes=output.stat().st_size,
                          sha256=hashlib.sha256(output.read_bytes()).hexdigest()), sort_keys=True))


if __name__ == '__main__':
    main()
