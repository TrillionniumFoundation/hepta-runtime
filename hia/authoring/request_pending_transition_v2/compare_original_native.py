#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the original Rust v2 execution to every retained native response byte."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--oracle', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, 'use Python -I -B without optimization')
    inputs = args.inputs.resolve(strict=True)
    prepared_raw = (inputs / 'prepared-r2/PREPARED.json').read_bytes()
    prepared = json.loads(prepared_raw)
    native_raw = (inputs / 'native-observation-r1/NATIVE.json').read_bytes()
    native = json.loads(native_raw)
    build_raw = (inputs / 'native-build-r1/BUILD.json').read_bytes()
    build = json.loads(build_raw)
    source = (inputs / 'runtime_overlay/hia/native/request_pending_transition_v2.hepta').read_bytes()
    image = (inputs / 'native-build-r1/request_pending_transition_v2_x86_64.bin').read_bytes()
    output = (inputs / 'native-observation-r1/native-output.bin').read_bytes()
    oracle_receipt_raw = (args.oracle / 'ORACLE.json').read_bytes()
    oracle = json.loads(oracle_receipt_raw)
    original = (args.oracle / 'oracle-output.bin').read_bytes()
    require(prepared['unchanged_production_bodies'] is True and oracle['status'] == 'PASS'
            and oracle['source_owner_unchanged'] is True and oracle['unchanged_production_bodies'] is True,
            'unchanged original production oracle did not pass')
    require(oracle['rustc_version'].startswith('rustc 1.95.0 (')
            and 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860\n' in oracle['rustc_version'],
            'original exact Rust compiler differs')
    require(oracle['original_sources'] == prepared['original_sources']
            and oracle['original_functions'] == prepared['original_functions']
            and oracle['prepared_receipt'] == native['prepared_receipt'] == pin(prepared_raw)
            and oracle['oracle_source'] == prepared['oracle_source'] == pin((inputs / 'prepared-r2/oracle.rs').read_bytes())
            and oracle['input'] == prepared['oracle_input'] == pin((inputs / 'prepared-r2/oracle-input.bin').read_bytes()),
            'original oracle source and input lineage differ')
    require(native['status'] == 'NATIVE_COMPLETE_ORIGINAL_RUST_V2_COMPARISON_PENDING'
            and native['source_unchanged'] is True and native['semantic_calls'] == oracle['cases'] == prepared['cases'] == 821
            and native['abi_controls'] == 66 and native['native_calls'] == 887
            and native['native_input'] == prepared['native_input'] == pin((inputs / 'prepared-r2/native-input.bin').read_bytes())
            and prepared['cases_file'] == pin((inputs / 'prepared-r2/cases.json').read_bytes()),
            'retained guarded native execution lineage differs')
    require(native['build_receipt'] == pin(build_raw)
            and native['component_source'] == build['component_source'] == pin(source)
            and native['component_image'] == build['component_image'] == pin(image)
            and build['source_unchanged'] is True and build['hosted_compiler_executed'] is False
            and native['compiler_commit'] == build['compiler_commit'] == '7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631'
            and native['compiler_image'] == build['compiler_image'],
            'actual compiler, source or image differs')
    require(native['native_output'] == pin(output) and oracle['output'] == pin(original)
            and len(original) == 821 * 176 and original == output,
            'original Rust and native complete 176-byte outputs differ')
    receipt = {'schema': 'hepta.runtime.pending-transition.original-rust-native-comparison.v2',
        'status': 'PASS', 'full_response_bytes': 176, 'original_rust_full_byte_comparisons': 821,
        'abi_controls': 66, 'native_calls': 887, 'oracle_receipt': pin(oracle_receipt_raw),
        'native_receipt': pin(native_raw), 'build_receipt': pin(build_raw),
        'prepared_receipt': pin(prepared_raw), 'component_source': pin(source),
        'component_image': pin(image), 'original_rust_output': pin(original), 'native_output': pin(output),
        'compiler_commit': build['compiler_commit'], 'compiler_image': build['compiler_image'],
        'new_current_8c_compiler_qualification': False, 'runtime_8e_qualification': False,
        'redb_consumer_qualification': False, 'whole_product_hia': False, 'production_activated': False}
    with args.output.open('x') as stream:
        stream.write(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    print(json.dumps(receipt, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
