#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain the entire ordinary provider gate around an explicit native request owner."""
from __future__ import annotations

import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / 'current_slot_result_provider_v1'
ORIGINAL_PIN = {'bytes': 25951, 'sha256': '87cb04a67de2604e15c96fe9e0f16a6bc5c78fafbc41915ac09f19c073bec600'}


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def generate(original, component):
    if pin(original) != ORIGINAL_PIN:
        raise ValueError('complete original ordinary provider source changed')
    edits = []
    def edit(before, after):
        edits.append((before, after))
    edit('Finite ordinary provider -> real Worker -> original report/wire qualification.',
         'Native request -> ordinary provider/Worker -> original report/wire qualification.')
    edit("FIELDS = ('st_dev',", "COMPONENT_PIN = " + repr(pin(component)) + "\nFIELDS = ('st_dev',")
    edit("'hepta.runtime.slot-result-ordinary-provider.v1'", "'hepta.runtime.worker-request-five-owner-provider.v1'")
    edit("'native_result_decision_and_JSON': True, 'journal_and_ledger_native': True,",
         "'native_result_decision_and_JSON': True, 'journal_and_ledger_native': True,\n"
         "            'request_JSON_canonical_digest_and_admission_native': True,\n"
         "            'selected_helpers': 5, 'slot_owners': 3, 'identity_companion': True,\n"
         "            'foreign_request_materialization_is_python': True,")
    edit("        observer_raw = capture.take(author / 'observer.rs')",
         "        component_path = author / 'request_component.py'\n"
         "        component_raw = capture.take(component_path, COMPONENT_PIN)\n"
         "        component = load_captured('_five_owner_request_component', component_path, component_raw)\n"
         "        capture.take(Path(__file__).resolve())\n"
         "        retained_author = author.parent / 'current_slot_result_provider_v1'\n"
         "        observer_raw = capture.take(retained_author / 'observer.rs')")
    edit("        main_raw = capture.take(author / 'main.rs')",
         "        main_raw = capture.take(retained_author / 'main.rs')")
    edit("        slot = args.construction / 'native-slot-status'",
         "        require(construction['schema'] == 'hepta.runtime.current-worker-request-five-owner-construction.v1'\n"
         "                and construction['selected_helpers'] == 5 and construction['slot_owners'] == 3\n"
         "                and construction['request_owner'] is True and construction['identity_companion'] is True\n"
         "                and construction['worker_business_execution_qualified'] is False\n"
         "                and construction['whole_worker_native'] is False\n"
         "                and construction['production_activated'] is False, 'explicit five-owner preparation required')\n"
         "        request_source = pin(capture.take(hepta / component.SOURCE))\n"
         "        identity_source = pin(capture.take(hepta / component.IDENTITY_SOURCE))\n"
         "        require(request_source == construction['worker_request_source']\n"
         "                and identity_source == construction['identity_source'], 'actual current application source differs')\n"
         "        slot = args.construction / 'native-slot-status'")
    edit("            capture.recheck()\n            return observed",
         "            selection = dict(compiler_sha256=preparation['compiler_sha256'],\n"
         "                cold_report_sha256=preparation['cold_report_sha256'],\n"
         "                cold_profile=preparation['cold_profile'], source_manifest=preparation['source_manifest'])\n"
         "            request = component.inspect(capture, args.construction / 'worker-request',\n"
         "                                        source_input=request_source, **selection)\n"
         "            identity = component.inspect_identity(capture, args.construction / 'identity',\n"
         "                                                 source_input=identity_source, **selection)\n"
         "            require(request == construction['worker_request_component']\n"
         "                    and identity == construction['identity_component'], 'original request or identity build changed')\n"
         "            selected = component.inspect_bundle(capture, args.construction / 'native-helpers.json',\n"
         "                identity=identity, slot_identities=preparation['identities'], request=request)\n"
         "            require(selected == construction['selected_bundle'], 'actual five-owner bundle differs')\n"
         "            report['worker_request_component'] = request\n"
         "            report['identity_component'] = identity\n"
         "            report['selected_bundle'] = selected\n"
         "            capture.recheck()\n            return observed")
    edit("        capture.take(args.binary)",
         "        # Reuse the exact original compiled observer; every original source body\n"
         "        # is independently checked above and after the actual new Worker calls.\n"
         "        binary_pin = {'bytes': 12269344, 'sha256': '9362e4e3a50a90fe12873f079fee3b09e81dda31f6b8e40e590e187c09b9ed0b'}\n"
         "        capture.take(args.binary, binary_pin)\n"
         "        report['original_observer_binary'] = binary_pin\n"
         "        report['new_Rust_compilation_claimed'] = False")
    edit("            argv = [params['executable'], *params['args']]",
         "            require(type(params['args']) is list and all(type(item) is str for item in params['args']),\n"
         "                    'complete original Worker argv required')\n"
         "            for flag, expected in (('--native-helpers-manifest', str(bundle)),\n"
         "                                   ('--expected-native-helpers-sha256', bundle_sha)):\n"
         "                require(params['args'].count(flag) == 1, 'original provider omitted or repeated native selection')\n"
         "                index = params['args'].index(flag)\n"
         "                require(index + 1 < len(params['args']) and params['args'][index + 1] == expected,\n"
         "                        'original Worker selected another helper bundle')\n"
         "            argv = [params['executable'], *params['args']]")
    edit("        report.update(status='ORDINARY_PROVIDER_WORKER_SLOT_RESULT_PASS', complete_original_tools=11,",
         "        require(len(report['worker_calls']) == 45 and len(failures) == 11,\n"
         "                'complete original 45 Worker calls and 11 report refusals required')\n"
         "        report.update(status='ORDINARY_PROVIDER_NATIVE_REQUEST_AND_SLOT_PASS', complete_original_tools=11,")
    raw = original
    for before, after in edits:
        before, after = before.encode(), after.encode()
        if raw.count(before) != 1:
            raise ValueError('unique whole-source insertion required: ' + before.decode())
        raw = raw.replace(before, after, 1)
    restored = raw
    for before, after in reversed(edits):
        before, after = before.encode(), after.encode()
        if restored.count(after) != 1:
            raise ValueError('unique whole-source inverse required')
        restored = restored.replace(after, before, 1)
    if restored != original:
        raise ValueError('whole ordinary provider gate did not survive the inverse')
    compile(raw, 'qualify.py', 'exec')
    relation = {'schema': 'hepta.runtime.worker-request-consumer-source-inverse.v1',
        'before': pin(original), 'after': pin(raw),
        'before_base64': base64.b64encode(original).decode(),
        'edits': [list(row) for row in edits], 'complete_forward_and_inverse': True,
        'original_business_and_refusal_bodies_retained': True,
        'original_120_second_Worker_and_30_second_observer_budgets_retained': True,
        'native_entries': 0, 'new_runtime_qualification_claimed': False}
    return raw, relation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    original = (ORIGINAL / 'qualify.py').read_bytes()
    component = (HERE / 'request_component.py').read_bytes()
    raw, relation = generate(original, component)
    files = {'qualify.py': raw,
             'SOURCE_INVERSE.json': (json.dumps(relation, sort_keys=True, indent=2) + '\n').encode()}
    for name, content in files.items():
        if args.check:
            if (HERE / name).read_bytes() != content:
                raise ValueError('derived original consumer changed: ' + name)
        else:
            (HERE / name).write_bytes(content)
    print(json.dumps({'status': 'SOURCE_AUTHOR_PASS', 'native_entries': 0,
                      'files': {name: pin(value) for name, value in files.items()}}, sort_keys=True))


if __name__ == '__main__':
    main()
