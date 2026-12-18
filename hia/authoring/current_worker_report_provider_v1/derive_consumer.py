#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the new explicit Worker report composition with full source inverses."""
from __future__ import annotations

import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / 'current_worker_request_provider_v1'
INPUTS = {
    'prepare.py': {'bytes': 12730, 'sha256': '5f99d0ce7e1d3ae421ac16d0cf12a8a3c782bba284a3a00e89e4c27e0997bb45'},
    'qualify.py': {'bytes': 30038, 'sha256': '733d1e98c97e45118044dacf12b42e3fee6878acbd3d4ca80520a91834cc69af'},
}


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def generate(inputs, component, authored_edits):
    if set(inputs) != set(INPUTS) or set(authored_edits) != {'schema', 'files'}:
        raise ValueError('complete original author domain required')
    if authored_edits['schema'] != 'hepta.runtime.worker-report-source-edits.v1' or set(authored_edits['files']) != set(INPUTS):
        raise ValueError('exact report source-edit domain required')
    products, relations = {}, {}
    for name, original in inputs.items():
        if pin(original) != INPUTS[name]:
            raise ValueError('original five-owner source changed: ' + name)
        edits = [[before.encode(), after.replace('__REPORT_COMPONENT_PIN__', repr(pin(component))).encode()]
                 for before, after in authored_edits['files'][name]]
        raw = original
        for before, after in edits:
            if not before or before == after or raw.count(before) != 1:
                raise ValueError('unique forward edit required: ' + name)
            raw = raw.replace(before, after, 1)
        restored = raw
        for before, after in reversed(edits):
            if restored.count(after) != 1:
                raise ValueError('unique complete source inverse required: ' + name)
            restored = restored.replace(after, before, 1)
        if restored != original:
            raise ValueError('whole original source inverse differs: ' + name)
        compile(raw, name, 'exec')
        products[name] = raw
        relations[name] = {
            'schema': 'hepta.runtime.worker-report-complete-source-inverse.v1',
            'before': pin(original), 'after': pin(raw),
            'before_base64': base64.b64encode(original).decode(),
            'edits': [[before.decode(), after.decode()] for before, after in edits],
            'complete_forward_and_inverse': True,
            'original_request_and_three_slot_owner_bodies_retained': True,
            'original_45_Worker_calls_and_11_report_refusals_retained': True,
            'original_20_10_3_compiler_60_slot_30_observer_120_Worker_budgets_retained': True,
            'native_entries': 0, 'production_activated': False, 'whole_worker_native': False,
        }
    return products, relations


def expected():
    inputs = {name: (ORIGINAL / name).read_bytes() for name in INPUTS}
    component = (HERE / 'report_component.py').read_bytes()
    edit_raw = (HERE / 'AUTHOR_EDITS.json').read_bytes()
    products, relations = generate(inputs, component, json.loads(edit_raw))
    products.update({('PREPARATION' if name == 'prepare.py' else 'CONSUMER') + '_SOURCE_INVERSE.json':
                     (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
                     for name, value in relations.items()})
    inputs_after = {name: (ORIGINAL / name).read_bytes() for name in INPUTS}
    if (inputs_after != inputs or (HERE / 'report_component.py').read_bytes() != component
            or (HERE / 'AUTHOR_EDITS.json').read_bytes() != edit_raw):
        raise ValueError('original author inputs changed')
    return products


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    products = expected()
    for name, raw in products.items():
        if args.check:
            if (HERE / name).read_bytes() != raw:
                raise ValueError('derived source or inverse differs: ' + name)
        else:
            (HERE / name).write_bytes(raw)
    # Publication is followed by a second full generation and byte readback.
    if expected() != products or any((HERE / name).read_bytes() != raw for name, raw in products.items()):
        raise ValueError('source publication changed an original input or generated output')
    print(json.dumps({'status': 'SOURCE_AUTHOR_PASS', 'native_entries': 0,
                      'files': {name: pin(raw) for name, raw in products.items()}}, sort_keys=True))


if __name__ == '__main__':
    main()
