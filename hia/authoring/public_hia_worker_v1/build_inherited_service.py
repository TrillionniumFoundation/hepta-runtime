#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the inherited-lock HIA state and retain every other sealed role.

The exact original service is decomposed and reconstructed independently.
The original native HIA packer performs the final composition. This records
native component construction and controls; it makes no cold-release claim.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

BASE = (9116412, 'd147de57158df41b51a616416e73b444aad5263bf0c04dd01a26675f1884c72f')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def prefix_for(parts, prefix, holes, roles):
    result = bytearray(prefix)
    size = len(prefix) + sum(map(len, parts))
    struct.pack_into('<2Q', result, 96, size, size)
    target = len(prefix)
    for role, part in zip(roles, parts, strict=True):
        at = holes[role]
        struct.pack_into('<I', result, at, target - at - 4)
        target += len(part)
    for role, part in zip(('bridge', 'audit'), parts[-2:], strict=True):
        struct.pack_into('<I', result, holes[role + '_size'], len(part))
        result[holes[role + '_pin']:holes[role + '_pin'] + 32] = hashlib.sha256(part).digest()
    return bytes(result)


def build(args):
    root = args.source.resolve(strict=True)
    sys.path.insert(0, str(root))
    author_path = Path(__file__).with_name('author_inherited_state.py')
    spec = importlib.util.spec_from_file_location('inherited_state_author', author_path)
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    values = author.outputs(root)
    for name, data in values.items():
        if (args.state / name).read_bytes() != data:
            raise ValueError('complete inherited state source differs: ' + name)
    from tools import generate_hia_mcp_service as service
    from tools.qualify_hia_mcp_request_history_seed import HistorySeeds, native_call
    original = args.baseline.read_bytes()
    if (len(original), hashlib.sha256(original).hexdigest()) != BASE:
        raise ValueError('complete fixed sealed service differs')
    prefix, holes = service.template()
    starts = [holes[role] + 4 + struct.unpack_from('<I', original, holes[role])[0]
              for role in service.ROLES]
    ends = starts[1:] + [len(original)]
    if starts[0] != len(prefix) or any(a >= b for a, b in zip(starts, ends, strict=True)):
        raise ValueError('complete original role extents differ')
    retained = [original[a:b] for a, b in zip(starts, ends, strict=True)]
    if prefix_for(retained, prefix, holes, service.ROLES) + b''.join(retained) != original:
        raise ValueError('complete original native template reconstruction differs')
    seeds = HistorySeeds(root, args.bootstrap, args.output)
    report = {'schema': 'hepta.hia.mcp.inherited-controller-native-component.v1',
              'passed': False, 'whole_cold_qualified': False,
              'public_worker_dispatch_qualified': False, 'original_service': pin(original),
              'state_sources': {name: pin(data) for name, data in values.items()},
              'original_roles': {role: pin(raw) for role, raw in zip(service.ROLES, retained, strict=True)},
              'refusals': []}
    try:
        state = seeds.compile(values[author.NAME + '.hepta'], 'div-word')
        packer_source = (root / 'examples/hia_bootstrap/mcp_service_packer.hepta').read_bytes()
        if pin(packer_source) != {'bytes': 41180, 'sha256': 'b1149bb77c6cfe31b344ae220eae888ff8a93dcb73f75981932d28a697967226'}:
            raise ValueError('complete original native service packer source differs')
        packer = seeds.compile(packer_source, 'div-word')
        if not 0 < len(state) <= 1048576 or not 0 < len(packer) <= 1048576:
            raise ValueError('new native state or original packer exceeds the original role capacity')
        (args.output / 'state.flat').write_bytes(state)
        (args.output / 'packer.flat').write_bytes(packer)
        parts = list(retained)
        parts[service.ROLES.index('state')] = state
        wire = (struct.pack('<8s' + 'Q' * len(parts), b'HIAMSP03', *map(len, parts))
                + b''.join(hashlib.sha256(part).digest() for part in parts[-2:]) + b''.join(parts))
        status, elf = native_call(packer, wire, 67108864)
        if status != len(elf) or elf != prefix_for(parts, prefix, holes, service.ROLES) + b''.join(parts):
            raise ValueError('native composition differs from the complete independent template')
        for label, malformed in [('truncated', wire[:-1]), ('trailing', wire + b'\0'),
                                 ('wrong-magic', b'\0' * 8 + wire[8:])]:
            code, output = native_call(packer, malformed, 67108864)
            if code != 4294967295 or output:
                raise ValueError('original native packer refusal differs: ' + label)
            report['refusals'].append({'case': label, 'status': code, 'output_bytes': len(output)})
        target = args.output / 'hia-mcp-service-inherited-controller-v1'
        target.write_bytes(elf)
        target.chmod(0o500)
        if original != args.baseline.read_bytes() or values != author.outputs(root):
            raise ValueError('fixed source or original service changed during construction')
        for name, raw in values.items():
            if (args.state / name).read_bytes() != raw:
                raise ValueError('inherited state changed during construction')
        report.update(passed=True, executable={'path': str(target), **pin(elf)},
                      state_image=pin(state), original_packer_source=pin(packer_source),
                      original_packer_image=pin(packer), complete_template_exact=True,
                      all_other_native_roles_retained=True,
                      output_roles={role: pin(raw) for role, raw in zip(service.ROLES, parts, strict=True)})
        return report
    finally:
        seeds.save()
        (args.output / 'component.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'state', 'bootstrap', 'baseline', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    result = build(parser.parse_args())
    print(json.dumps({name: result[name] for name in ('passed', 'executable', 'all_other_native_roles_retained')}, sort_keys=True))


if __name__ == '__main__':
    main()
