#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run every retained post-fork gate with the explicitly selected 7dffa867_rebuilt_20261209 compiler.

Invoke under the unchanged external 300-second aggregate supervisor. This
entry also measures preparation and independent readback against those same
300 seconds. A successful receipt additionally requires a successful process.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import sys
import time
import traceback
import types

PROFILE = 'native/current_hia_compiler_7dffa867_rebuilt_20261209.json'
HERE = 'authoring/ssh_master_async'
SELF = HERE + '/qualify_postfork_7dffa867_rebuilt_20261209.py'
EXECUTED_PATH = Path(__file__).absolute()
EXECUTED_SOURCE = EXECUTED_PATH.read_bytes()


def retained_arguments(arguments):
    """Remove only the explicit new selection; all original arguments survive."""
    result, selected, index = [], [], 0
    while index < len(arguments):
        token = arguments[index]
        if token == '--compiler-profile':
            if index + 1 >= len(arguments):
                raise ValueError('explicit compiler profile value missing')
            selected.append(arguments[index + 1])
            index += 2
        elif token.startswith('--compiler-profile='):
            selected.append(token.split('=', 1)[1])
            index += 1
        else:
            result.append(token)
            index += 1
    if selected != [PROFILE]:
        raise ValueError('exactly one explicit 7dffa867_rebuilt_20261209 compiler profile is required')
    return result


def source_module(path, name):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


def main():
    started_ns = time.monotonic_ns()
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree', 'producer-commit'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--compiler-profile', choices=(PROFILE,), required=True)
    args = parser.parse_args()
    if not (sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize):
        raise ValueError('qualification requires isolated Python -I -B without optimization')
    original_args = retained_arguments(sys.argv[1:])
    for name in ('runtime', 'hepta', 'cold'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    if (args.output.exists() or args.output.parent.resolve(strict=True) != args.output.parent
            or args.output.is_relative_to(args.runtime) or args.output.is_relative_to(args.hepta)):
        raise ValueError('fresh qualification output outside both source trees required')
    area = args.output.with_name(args.output.name + '-7dffa867_rebuilt_20261209-provider')
    api = source_module(args.runtime / HERE / 'current_compiler_provider.py', 'current_7dffa867_rebuilt_20261209_provider')
    provider, saved_argv = None, list(sys.argv)
    report = {'schema': 'hepta.runtime.7dffa867_rebuilt_20261209-postfork-qualification.v1', 'status': 'INCOMPLETE',
              'native_qualified': False, 'selected_compiler_profile': PROFILE,
              'original_domains': [12, 32, 9], 'additional_postfork_cases': 9,
              'original_aggregate_seconds': 300, 'external_aggregate_supervisor_required': True,
              'complete_master_async_integrated': False, 'public_hub_integrated': False,
              'production_activated': False, 'distribution_qualified': False,
              'historical_receipts_relabelled': False}
    try:
        provider = api.Provider(args, area, started_ns)
        api.require(EXECUTED_PATH == args.runtime / SELF
                    and provider.captured[EXECUTED_PATH] == EXECUTED_SOURCE,
                    'executed current qualifier differs from its exact Runtime input')
        original = provider.load('qualify_postfork.py', 'compiler_7dffa867_rebuilt_20261209_complete_postfork_qualification')
        sys.argv[:] = [original.__file__, *original_args]
        original.main()
        sys.argv[:] = saved_argv
        provider.check_budget()
        reader_path = args.runtime / HERE / 'read_postfork_7dffa867_rebuilt_20261209.py'
        reader = source_module(reader_path, 'compiler_7dffa867_rebuilt_20261209_independent_terminal_reader')
        api.require(api.read(reader_path) == provider.captured[reader_path],
                    'executed terminal reader differs from its bound source')
        readback = reader.inspect(provider, api)
        readback_path = area / 'PROVIDER_READBACK.json'
        api.put(readback_path, readback)
        provider.recheck()
        report.update(status='CURRENT_7DFFA867_REBUILT_20261209_ORIGINAL_53_AND_POSTFORK_9_NATIVE_PASS',
            native_qualified=True, runtime=provider.expected_runtime,
            compiler=provider.context.compiler.identity, source_binding=api.pin(provider.binding_raw),
            complete_source_binding_relation=provider.binding_relation,
            provider_source_inputs=provider.source_inputs,
            independent_readback={'path': str(readback_path), **api.pin(api.read(readback_path))},
            physical_source_relations=provider.programs, actual_fresh_current_images=10,
            qualified_elapsed_ns=provider.check_budget())
    except BaseException:
        report['status'], report['native_qualified'] = 'INCOMPLETE', False
        report['error'] = traceback.format_exc()
        raise
    finally:
        sys.argv[:] = saved_argv
        report['elapsed_ns'] = time.monotonic_ns() - started_ns
        if report['elapsed_ns'] >= 300_000_000_000:
            report['status'], report['native_qualified'] = 'INCOMPLETE', False
            report['original_aggregate_exhausted'] = True
        if provider is not None:
            api.put(area / 'PROVIDER_QUALIFICATION.json', report)
        print(json.dumps({'status': report['status'], 'native_qualified': report['native_qualified']}), flush=True)
    provider.check_budget()
    api.require(report['native_qualified'] is True, 'current provider qualification incomplete')


if __name__ == '__main__':
    os.umask(0o022)
    main()
