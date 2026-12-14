#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile only the current schema data cores with the pinned development B3."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
from pathlib import Path
import sys

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'generated', 'compiler', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    compiler = a.compiler.read_bytes()
    assert pin(compiler) == {'bytes': 646696, 'sha256': '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'}
    author_bytes = (a.generated / 'AUTHOR.json').read_bytes()
    author = json.loads(author_bytes)
    sys.path.insert(0, str(a.hepta.resolve()))
    from tools.qualify_hia_selfhost import compile_stage
    a.output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='hepta.runtime.current-tool-schema.development-build.v1', status='RUNNING',
        author=pin(author_bytes), compiler=pin(compiler), members={}, compiler_development_only=True,
        application_executed=False, public_route_registered=False, production_qualified=False,
        old_stack_removal_qualified=False)
    try:
        for profile, expected in author['members'].items():
            source_path = a.generated / ('runtime_current_schema_' + profile + '_v1.hepta')
            source = source_path.read_bytes()
            assert pin(source) == expected['source']
            image, receipt = compile_stage(a.output, profile, a.compiler, source)
            report['members'][profile] = dict(source=str(source_path), source_identity=pin(source),
                image=str(image), image_identity=pin(image.read_bytes()), receipt=receipt)
            print(json.dumps({'profile': profile, 'receipt': receipt}, sort_keys=True), flush=True)
            assert receipt['status'] == 'returned' and receipt['abi_status'] == 0
            assert receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded'] == []
        assert a.compiler.read_bytes() == compiler
        assert (a.generated / 'AUTHOR.json').read_bytes() == author_bytes
        report['status'] = 'BUILD_ONLY'
    except Exception as error:
        report['status'] = 'FAILED'
        report['exception'] = repr(error)
        raise
    finally:
        (a.output / 'BUILD.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
