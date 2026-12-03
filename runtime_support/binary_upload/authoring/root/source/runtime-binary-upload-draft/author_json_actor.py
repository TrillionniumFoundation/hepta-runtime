#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose the original Python bytes and value ABIs without host interpretation."""
from pathlib import Path
import argparse, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['runtime', 'hepta', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    support_path = args.runtime / 'authoring/public_publication_v1/source_support.py'
    spec = importlib.util.spec_from_file_location('upload_source_support', support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    baseline = (args.runtime / 'native/public_binary_write_body.hepta').read_bytes()
    composition = json.loads((args.runtime / 'native/public_binary_write_body_composition.json').read_bytes())
    assert composition['source'] == support.identity(baseline)
    aliases = composition['aliases']
    roots = {name: aliases[name] for name in ['load', 'get', 'put', 'copy_in', 'copy_out', 'copy_within']}
    constants = dict(INVALID=0xffffffff, CAPACITY=0xfffffffe, NEXT=0xfffffffd,
                     LIMIT=0xffff0000, **{key: support.WORD(value) for key, value in {
                         'REQUEST': 'HBUJQ001', 'RESPONSE': 'HBUJR001',
                         'WORK': 'HBUJW001', 'DECODED': 'HPYDER01',
                         'VALUE_REQUEST': 'HPYJSQ01', 'VALUE_RESPONSE': 'HPYJSR01'}.items()})
    pseudo = (HERE / 'json_actor.pseudo').read_text()
    source, names, proof = support.compile_new(support.tools(args.hepta), baseline,
        roots, pseudo, constants, 'runtime_binary_upload_json')
    proof.update(schema='hepta.runtime.binary-upload-json.author.v1', names=names,
        constants=constants, baseline=support.identity(baseline),
        author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()), abi=support.identity((HERE / 'JSON_ABI.md').read_bytes()),
        actual_byte_decoder_required=True, actual_value_owner_required=True,
        original_complete_child_frames_retained=True, callsite_budgets_explicit=True,
        filesystem_effects=False, public_route_qualified=False, native_executed=False)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'binary_upload_json.hepta').write_bytes(source)
    (out / 'binary_upload_json_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ['source', 'functions', 'blocks', 'operations']}), flush=True)
if __name__ == '__main__': main()
