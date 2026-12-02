#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Connect actual bounded UniqueJson ownership to the retained HIA verifier."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('rea_verify_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    original = (root / 'native/rea_evidence_verify_flow.hepta').read_bytes()
    composition = json.loads((root / 'native/rea_evidence_verify_flow_composition.json').read_bytes())
    support.require(support.SHA(original) == composition['source_sha256'], 'retained complete verify flow source')
    renamed, changes = support.renamed(api, original, {
        'HRGVFQ01': 'HRRVFQ01', 'HRGVFR01': 'HRRVFR01',
        'HRGVFW01': 'HRRVFW01', 'HREVBR01': 'HRRABR01',
    }, 'runtime_public_rea_verify_flow')
    labels = {
        'REQUEST': 'HRRVFQ01', 'RESPONSE': 'HRRVFR01', 'STATE': 'HRRVFW01',
        'BORROW': 'HRRABR01', 'FILE_RESPONSE': 'HRFDRS01',
        'ALLOCATION_RESPONSE': 'HRRAAR01', 'UNIQUE_REQUEST': 'HRAUDQ01',
        'UNIQUE_RESPONSE': 'HRAUDR01', 'SPAN_NUMBER_REQUEST': 'HJSVS002',
        'SPAN_NUMBER_RESPONSE': 'HJSVR002', 'FINISH_RESPONSE': 'HRAVFR01',
        'ERROR_REQUEST': 'HREVEQ01', 'ERROR_RESPONSE': 'HREVER01',
    }
    constants = {name: support.WORD(value) for name, value in labels.items()}
    pseudo = (HERE / 'flow.pseudo').read_text()
    raw, names, proof = support.compile_delta(api, renamed, composition['functions'], pseudo, constants, 'runtime_public_rea_verify_flow')
    proof.update(schema='hepta.runtime.public-rea-verify.flow-author.v1', aliases=names,
                 baseline=support.identity(original), private_magic_changes=changes,
                 input=support.identity(pseudo.encode()),
                 actual_unique_json_required=True, readonly_exclusive_arena=True,
                 no_value_edit_or_commit_claim=True,
                 public_route_qualified=False, whole_runtime_qualified=False)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'public_rea_verify_flow.hepta').write_bytes(raw)
    (out / 'public_rea_verify_flow_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}), flush=True)


if __name__ == '__main__':
    main()
