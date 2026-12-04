#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Relocate the complete existing owned continuation pair for native HIA calls.

The original source is kept intact. High ownership bits use full 64-bit
register masks; x86 sign-extended imm32 cannot encode slots 98 and 99.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

PINS = {
    'scripts/runtime_mcp_task_health.S': (10977, '1f2a2c5c160141cb630f48d16ee91edd981d9eabadba1f6be0a7b8a972834062'),
    'scripts/runtime_mcp_health_bridge.S': (5139, 'ce47c7fda1c916fbb14d9365367ec6455ffc2a870eca7f03cab0a6c623e99faa'),
}


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def derive(root):
    originals = {name: (root / name).read_bytes() for name in (
        'scripts/runtime_mcp_task_health.S', 'scripts/runtime_mcp_health_bridge.S')}
    for name, raw in originals.items():
        if (len(raw), hashlib.sha256(raw).hexdigest()) != PINS[name]:
            raise ValueError('complete original continuation source differs: ' + name)
    files = {}
    for name, raw in originals.items():
        text = raw.decode()
        text = text.replace('runtime_health_', 'runtime_hia_').replace('pump_health_', 'pump_hia_')
        text = text.replace('pump_resume_health', 'pump_resume_hia').replace('pump_service_health', 'pump_service_hia')
        text = text.replace('pump_close_health', 'pump_close_hia')
        text = text.replace('PN_H_', 'PN_HIA_').replace('PM_HEALTH_HUB', 'PM_HIA_HUB')
        text = text.replace('ph_', 'phi_').replace('hhp_', 'hiap_').replace('PH_MASK', 'PHI_MASK').replace('PH_OUTPUT', 'PHI_OUTPUT')
        # Numeric slot identities are syntax-directed; unrelated literals stay.
        text = re.sub(r'(?<![0-9])83\*', '98*', text)
        text = re.sub(r'(?<![0-9])84\*', '99*', text)
        text = text.replace('],83\n', '],98\n').replace('],84\n', '],99\n')
        text = text.replace('[r15+496]', '[r15+504]')
        text = text.replace('[r15+RG_WORK_HIGH],19', '[r15+RG_WORK_HIGH],34')
        text = text.replace('[r15+RG_OUTPUT_HIGH],19', '[r15+RG_OUTPUT_HIGH],34')
        text = text.replace('[r15+RG_WORK_HIGH],20', '[r15+RG_WORK_HIGH],35')
        text = text.replace('[r15+RG_OUTPUT_HIGH],20', '[r15+RG_OUTPUT_HIGH],35')
        if name.endswith('task_health.S'):
            text = text.replace('.equ PHI_MASK,1572864', '.equ PHI_MASK,51539607552')
            text = text.replace('.equ PHI_OUTPUT,524288', '.equ PHI_OUTPUT,17179869184')
            text = text.replace('    and eax,PHI_MASK\n', '    mov rdx,PHI_MASK\n    and rax,rdx\n')
            text = text.replace('    cmp eax,PHI_MASK\n', '    cmp rax,rdx\n')
            text = text.replace('    cmp eax,PHI_OUTPUT\n', '    mov rdx,PHI_OUTPUT\n    cmp rax,rdx\n')
            for register in ('WORK', 'OUTPUT'):
                old = f'    and qword ptr [r15+RG_{register}_HIGH],-1572865\n'
                text = text.replace(old, f'    mov rax,-51539607553\n    and qword ptr [r15+RG_{register}_HIGH],rax\n')
            for field, mask in (('WORKMAP', 'PHI_MASK'), ('OUTMAP', 'PHI_OUTPUT')):
                text = text.replace(f'    cmp qword ptr [rbp+PN_HIA_{field}],{mask}\n',
                                    f'    mov rax,{mask}\n    cmp qword ptr [rbp+PN_HIA_{field}],rax\n')
            for field, mask in (('WORK', 'PHI_MASK'), ('OUTPUT', 'PHI_OUTPUT')):
                text = text.replace(f'    or qword ptr [r15+RG_{field}_HIGH],{mask}\n',
                                    f'    mov rax,{mask}\n    or qword ptr [r15+RG_{field}_HIGH],rax\n')
            text = text.replace('mov qword ptr [rbp+PN_KIND],8', 'mov qword ptr [rbp+PN_KIND],9')
            output = 'runtime_mcp_task_hia_v1.S'
        else:
            old = ('    mov rax,[r15]\n    mov rsi,[rax+99*8]\n    xor edx,edx\n'
                   '    mov rcx,[rax+86*8]\n    xor r8d,r8d\n    call runtime_hia_hub_create\n')
            new = ('    mov rsi,[r15+24] /* Bound administrator startup snapshot. */\n'
                   '    call runtime_hia_hub_create\n')
            if text.count(old) != 1:
                raise ValueError('complete original hub creation anchor differs')
            text = text.replace(old, new, 1)
            output = 'runtime_mcp_hia_bridge_v1.S'
        text = re.sub(r'/\* Copyright.*?\*/',
                      '/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0\n'
                      ' * Native HIA service continuation pair 98/99. Complete original pair\n'
                      ' * relocation is recorded by author_async.py; no child is replayed. */',
                      text, count=1, flags=re.S)
        text = text.replace('/* high ownership bits9 and10: slots73 and74 */', '/* bits34/35: slots98/99 */')
        text = text.replace("/* slot84's capture is borrowed from its owned context */", '/* Only slot98 owns output; slot99 borrows capture. */')
        files[output] = text.encode()
    files['public_hia_async_derivation_v1.json'] = (json.dumps({
        'schema': 'hepta.runtime.public-hia-worker.async-relocation.v1',
        'inputs': {name: identity(raw) for name, raw in originals.items()},
        'outputs': {name: identity(raw) for name, raw in files.items()},
        'old_pair': [83, 84], 'new_pair': [98, 99],
        'old_ownership_bits': [19, 20], 'new_ownership_bits': [34, 35],
        'private_request_kind': 9, 'native_process_qualified': False,
        'public_route_qualified': False}, indent=2, sort_keys=True) + '\n').encode()
    for name, raw in originals.items():
        if (root / name).read_bytes() != raw:
            raise ValueError('original continuation source changed')
    return files


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    files = derive(a.runtime.resolve(strict=True))
    a.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        (a.output / name).write_bytes(raw)
    print(json.dumps({name: identity(raw) for name, raw in files.items()}, sort_keys=True))
