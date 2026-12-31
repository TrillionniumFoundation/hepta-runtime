#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the native original-record transition and checked count adjustment.

Only the typed, pure transition is moved here. Original table lookup, content
verification, deadline, pending-view publication and public routing stay with
their original owners until the complete integration has passed.
"""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ORIGINAL_COMMIT = '17ad19473e54624f2acde224a7e4fed66b24b0b6'
ORIGINAL_SHA256 = '1e9b09402344924e77d55d8b989c63315719b32dc076476bb0232724f9481859'


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def source_blocks(root):
    """Retain the production decision body verbatim for the independent oracle."""
    raw = (root / 'src/mcp/runtime/request_archive_index.rs').read_bytes()
    if hashlib.sha256(raw).hexdigest() != ORIGINAL_SHA256:
        raise ValueError('original metadata source changed; review and requalify the new owner')
    text = raw.decode()
    start = text.index('\t\t\tif *key != id(&entry.record.request_id)? {', text.index('impl PendingView {'))
    end_token = '\t\t\tview.entries.insert(*key, entry.clone());'
    end = text.index(end_token, start) + len(end_token)
    transition = text[start:end]
    start = text.index('\tfn changed_count(prior: u64, change: i64) -> Result<u64> {', end)
    end = text.index('\n\tfn totals(', start)
    changed = text[start:end]
    return raw, transition, changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    support = load(root / 'hia/authoring/public_publication_v1/source_support.py', 'pending_source_support')
    api = support.tools(args.hepta.resolve(strict=True))
    predecessor = (root / 'hia/native/public_read_transport_result.hepta').read_bytes()
    composition = json.loads((root / 'hia/native/public_read_transport_result_composition.json').read_bytes())
    support.require(support.identity(predecessor) == composition['source'], 'primitive source differs')
    imports = {name: composition['aliases'][name] for name in ('load', 'get', 'put')}
    constants = {'SHORT': 0xfffffffe, 'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1,
                 'SIGN': 1 << 63, 'TRANSITION_REQUEST': support.WORD('HAPD0001'),
                 'COUNT_REQUEST': support.WORD('HAPC0001'), 'RESPONSE': support.WORD('HAPDR001')}
    pseudo = (HERE / 'transition.pseudo').read_bytes()
    original, transition, changed = source_blocks(root)
    assembly, names, proof = support.compile_new(api, predecessor, imports, pseudo.decode(), constants,
                                                 'runtime_request_pending_transition_v1')
    proof.update(schema='hepta.runtime.request-pending-transition.author.v1', aliases=names,
                 source_target_commit=ORIGINAL_COMMIT, source_owner='src/mcp/runtime/request_archive_index.rs',
                 original_source=support.identity(original), original_transition=support.identity(transition.encode()),
                 original_changed_count=support.identity(changed.encode()),
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
                 constants=constants, native_executed=False, public_route_qualified=False,
                 whole_runtime_replaced=False, production_activated=False, old_stack_removal_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'request_pending_transition_v1.hepta').write_bytes(assembly)
    (args.output / 'request_pending_transition_v1_composition.json').write_bytes(support.ENCODE(proof))
    (args.output / 'original_transition.rs.txt').write_text(transition)
    (args.output / 'original_changed_count.rs.txt').write_text(changed)
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
