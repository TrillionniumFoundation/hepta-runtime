#!/usr/bin/env python3
"""Reproduce the fixed root-owned HIA sources from this portable bundle."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent


def pin(path):
    raw = Path(path).read_bytes()
    return {'bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest()}


def relative(value):
    path = PurePosixPath(value)
    assert not path.is_absolute() and '..' not in path.parts and str(path) == value
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    bundle = HERE
    index = json.loads((bundle / 'PORTABLE_INDEX.json').read_bytes())
    for row in index['files']:
        path = bundle / relative(row['path'])
        assert path.is_file() and not path.is_symlink()
        assert pin(path) == {key:row[key] for key in ('bytes','sha256')}
        assert stat.S_IMODE(path.stat().st_mode) == row['mode']
    spec = importlib.util.spec_from_file_location('upload_authoring_compiler_check', bundle / 'compiler_check.py')
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    identity = check.check_dependency(args.hepta.resolve(strict=True))
    plan = json.loads((bundle / 'REBUILD_PLAN.json').read_bytes())
    source = bundle / 'source'
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = dict(schema='hepta.runtime.upload-root-portable-authoring.v1', status='RUNNING',
                  portable_index=pin(bundle / 'PORTABLE_INDEX.json'), compiler_identity=identity,
                  steps=[], products=[], external_runtime_paths=[], public_route_qualified=False)
    try:
        for step in plan['steps']:
            label = step['label']
            assert str(relative(label)) == label and '/' not in label
            argv = [sys.executable, '-B', str(source / relative(step['author'])), '--output', str(output / label)]
            if step['needs_hepta']:
                argv += ['--hepta', str(args.hepta.resolve(strict=True))]
            if step['runtime_argument']:
                argv += ['--runtime', str(source / 'runtime-native-health')]
            result = subprocess.run(argv, cwd=source, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'),
                                    capture_output=True, timeout=60)
            (output / (label+'.stdout')).write_bytes(result.stdout)
            (output / (label+'.stderr')).write_bytes(result.stderr)
            report['steps'].append(dict(label=label, returncode=result.returncode,
                stdout=pin(output / (label+'.stdout')), stderr=pin(output / (label+'.stderr'))))
            assert result.returncode == 0, (label, result.stderr.decode(errors='replace'))
            for product in step['products']:
                actual = output / label / relative(product['produced'])
                expected = source / relative(product['frozen_input'])
                assert actual.read_bytes() == expected.read_bytes(), (label, product)
                report['products'].append(dict(label=label, **product, **pin(actual)))
        for row in index['files']:
            assert pin(bundle / row['path']) == {key:row[key] for key in ('bytes','sha256')}
        assert check.check_dependency(args.hepta.resolve(strict=True)) == identity
        report.update(status='PASS', all_11_hia_sources_and_one_mechanical_carrier_exact=True,
                      all_authors_preimages_and_compiler_bytes_unchanged=True,
                      repository_relative_authoring_closure_complete=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report['seconds'] = time.monotonic()-started
        (output / 'REPRODUCTION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        print(json.dumps({key:value for key,value in report.items() if key not in ('compiler_identity','steps','products')}), flush=True)


if __name__ == '__main__':
    main()
