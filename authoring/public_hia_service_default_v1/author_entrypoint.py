#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the default cold CLI's exact graph checks with the new fixed slots."""
from pathlib import Path
import argparse
import hashlib
import json


PATH = 'scripts/hia_native_runtime_mcp_build.py'
PRIOR = {'bytes': 11302, 'sha256': 'e55c3b99ea5218349777fff3646f7aa00e7473d33e8aff90dd9ebdd115844ef5'}


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def derive(raw):
    assert identity(raw) == PRIOR
    original = current = raw.decode()
    changes = []
    def replace(before, after):
        nonlocal current
        assert current.count(before) == 1, before
        current = current.replace(before, after, 1)
        changes.append([before, after])
    replace('The default build includes 144 direct HIA members, the exact eight-member\n',
            'The default build includes 151 direct HIA members, the exact eight-member\n')
    replace('full-catalog HIA images inside the retained-catalog capability. It needs no existing worker or public binary. The\n',
            'full-catalog HIA images inside the retained-catalog capability. Its freshly compiled HIA service\n'
            'adds 61 runtime images, and its service-status helper adds eight. It needs no existing worker\n'
            'or public binary. The\n')
    replace('schema="hepta.runtime.public249-inode-route.build.v1"',
            'schema="hepta.runtime.public325-hia-service-route.build.v1"')
    replace('    for name in ("hepta", "output"):\n',
            '    for name in ("hepta", "output", "service-hepta", "service-cold"):\n')
    anchor = '    source, hepta, output = args.source.resolve(strict=True), args.hepta.resolve(strict=True), args.output.absolute()\n'
    replace(anchor, anchor + '    service_hepta = args.service_hepta.resolve(strict=True)\n'
            '    service_cold = args.service_cold.resolve(strict=True)\n')
    replace('        dependency_sources="runtime_support/bellman_port")\n',
            '        dependency_sources="runtime_support/bellman_port",\n'
            '        service_compiler_source=str(service_hepta), service_cold_receipt=str(service_cold),\n'
            '        independent_service_compiler_source_required=True)\n')
    replace('            bellman_port_package=package, bellman_worker_build=output / "worker")\n',
            '            bellman_port_package=package, bellman_worker_build=output / "worker",\n'
            '            service_hepta=service_hepta, service_cold=service_cold)\n')
    replace('require(len(MEMBERS) == 144 and len(EXTRA) == 98, "Fixed combined graph count changed.")',
            'require(len(MEMBERS) == 151 and len(EXTRA) == 128, "Fixed combined graph count changed.")')
    replace('                and EXTRA[83:] == ["health_gateway",',
            '                and EXTRA[83:98] == ["health_gateway",')
    replace('                    "binary_patch_inode_params", "inode_gateway", "inode_selector"],\n'
            '                "Fixed Batch/SDK descriptor bindings changed.")\n',
            '                    "binary_patch_inode_params", "inode_gateway", "inode_selector"]\n'
            '                and EXTRA[98:101] == ["hia_gateway", None, "hia_result"]\n'
            '                and EXTRA[101:120] == [None] * 19\n'
            '                and EXTRA[120:128] == ["service_gateway", "read_ssh", "service_params",\n'
            '                    "service_wire", "service_helpers", "service_pretty", None, None],\n'
            '                "Fixed Batch/SDK and public HIA/service descriptor bindings changed.")\n')
    replace('require(md["physical_images"] == 148 and len(md["members"]) == 144 and md["runtime_hia_images"] == 249,',
            'require(md["physical_images"] == 157 and len(md["members"]) == 151 and md["runtime_hia_images"] == 325,')
    replace('require(fresh == 144 - len(reuse), "Direct member compile/reuse count changed.")',
            'require(fresh == 151 - len(reuse), "Direct member compile/reuse count changed.")')
    replace('report.update(status="NATIVE_BUILD_PASS", physical_images=148, runtime_hia_images=249,\n'
            '            direct_hia_members=144, packed_hia_members=8, manifest=str(manifest),',
            'report.update(status="NATIVE_BUILD_PASS", physical_images=157, runtime_hia_images=325,\n'
            '            direct_hia_members=151, packed_hia_members=8, manifest=str(manifest),')
    replace('            fresh_packed_member_compiles=8, bootstrap_reused=args.bootstrap is not None,\n',
            '            fresh_packed_member_compiles=8, bootstrap_reused=args.bootstrap is not None,\n'
            '            fresh_embedded_service_compiles=64, embedded_service_runtime_images=61,\n'
            '            fresh_service_helper_compiles=8, service_helper_runtime_images=8,\n'
            '            hia_worker_slots=[98,99,100], service_status_slots=list(range(120,126)),\n'
            '            public_hia_service_source_registered=True, public_hia_service_qualified=False,\n')
    inverse = current
    for before, after in reversed(changes):
        assert inverse.count(after) == 1
        inverse = inverse.replace(after, before, 1)
    assert inverse == original
    compile(current, PATH, 'exec', dont_inherit=True)
    return current.encode(), {'schema': 'hepta.runtime.public-hia-service.entrypoint-author.v1',
        'path': PATH, 'prior': PRIOR, 'current': identity(current.encode()), 'changes': changes,
        'whole_original_entrypoint_inverse_exact': True,
        'complete_prior_slot_checks_retained': True, 'new_slots_checked_exactly': list(range(98,128)),
        'physical_images': 157, 'runtime_hia_image_instances': 325,
        'service_compiler_and_cold_inputs_explicitly_required': True,
        'whole_cold_qualified': False}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(); raw, proof = derive(a.base.read_bytes())
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output/'hia_native_runtime_mcp_build.py').write_bytes(raw)
    (a.output/'entrypoint_composition.json').write_text(json.dumps(proof, sort_keys=True, indent=2)+'\n')
    print(json.dumps(proof['current'], sort_keys=True))
