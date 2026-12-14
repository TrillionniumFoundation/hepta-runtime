#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Expose only the unchanged actual frontend selectors for a native diagnostic.

The only substituted function is the private diagnostic entry. Production
frontend sources and their selector functions remain physically unchanged.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import types

PSEUDO = '''def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o)<16 or length(w)<320 or length(s)>64:
        return 4294967295
    fill_range(w,0,320,0)
    copy_range(w,s,256,0,length(s))
    kind=tool_kind(w,256,length(s))
    put(w,112,kind)
    put(o,0,kind)
    put(o,8,binary_request_magic(w))
    return 16
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    support_path = runtime / 'authoring/public_publication_v1/source_support.py'
    raw = support_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'
    support = types.ModuleType('wait_diagnostic_probe_source_support')
    support.__file__ = str(support_path)
    exec(compile(raw, str(support_path), 'exec', dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    args.output.mkdir(parents=True, exist_ok=False)
    for version, source in (
        ('prior', runtime / 'native/public_process_observation_host_frontend.hepta'),
        ('wait', runtime / 'authoring/public_process_wait_v1/generated-components/public_process_wait_frontend_v1.hepta')):
        original = source.read_bytes()
        composition_path = source.with_name(source.stem + '_composition.json')
        composition_raw = composition_path.read_bytes()
        composition = json.loads(composition_raw)
        assert support.identity(original) == composition['source']
        before = api[3](original).as_dict()
        probe, aliases, proof = support.compile_delta(api, original, composition['aliases'], PSEUDO, {},
                                                      'process_wait_private_frontend_probe_' + version)
        assert proof['generated_functions'] == ['f0'] and aliases['entry'] == 'f0'
        after = api[3](probe).as_dict()
        assert after['functions'][1:] == before['functions'][1:]
        restored = copy.deepcopy(after)
        restored['module'] = before['module']
        restored['functions'][0] = before['functions'][0]
        assert api[4](restored).encode() == original
        assert source.read_bytes() == original and composition_path.read_bytes() == composition_raw
        proof.update(schema='hepta.runtime.process-wait-private-selector-probe.v1',
                     original_source=str(source), original_identity=support.identity(original),
                     private_diagnostic_entry_only=True, all_actual_selector_functions_unchanged=True,
                     public_route_qualified=False, complete_cold_qualified=False)
        (args.output / (version + '.hepta')).write_bytes(probe)
        (args.output / (version + '.json')).write_bytes(support.ENCODE(proof))


if __name__ == '__main__':
    main()
