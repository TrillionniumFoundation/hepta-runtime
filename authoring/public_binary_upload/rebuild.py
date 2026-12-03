#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce every upload transport/body/public derivation from retained source."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True


def pin(path):
    raw = path.read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def relative(value):
    path = Path(value)
    assert not path.is_absolute() and '..' not in path.parts and str(path) == value
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['runtime', 'hepta', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    assert HERE == root / 'authoring/public_binary_upload' and not output.exists()
    plan = json.loads((HERE / 'REBUILD_PLAN.json').read_bytes())
    frozen = json.loads((HERE / 'FROZEN_INPUTS.json').read_bytes())
    for name, identity in frozen['files'].items():
        path = root / relative(name)
        assert path.resolve() == path and path.is_file() and not path.is_symlink() and pin(path) == identity, name
    output.mkdir(parents=True)
    started = time.monotonic()
    report = dict(schema='hepta.runtime.upload-public.portable-authoring.v1', status='RUNNING',
                  plan=pin(HERE / 'REBUILD_PLAN.json'), frozen_inputs=pin(HERE / 'FROZEN_INPUTS.json'),
                  steps=[], products=[], external_runtime_source_paths=[], public_route_qualified=False)
    replacements = dict(runtime=str(root), hepta=str(args.hepta.resolve(strict=True)), out=str(output), here=str(HERE))
    try:
        for step in plan['steps']:
            name = str(relative(step['name']))
            assert '/' not in name
            author = HERE / relative(step['author'])
            command = [sys.executable, '-I', '-S', '-B', str(author)]
            command.extend(value.format(**replacements) for value in step['arguments'])
            before = time.monotonic()
            process = subprocess.run(command, cwd=root, capture_output=True, timeout=60)
            for stream, raw in [('stdout', process.stdout), ('stderr', process.stderr)]:
                (output / (name + '.' + stream)).write_bytes(raw)
            report['steps'].append(dict(name=name, command=command, returncode=process.returncode,
                timeout_seconds=60, elapsed_seconds=time.monotonic() - before,
                stdout=pin(output / (name + '.stdout')), stderr=pin(output / (name + '.stderr'))))
            assert process.returncode == 0 and not process.stderr, (name, process.stderr.decode(errors='replace'))
            for product in step['products']:
                path = output / name / relative(product['path'])
                assert pin(path) == product['pin'], (name, product['path'], pin(path), product['pin'])
                if product.get('installed'):
                    expected = root / relative(product['installed'])
                    assert path.read_bytes() == expected.read_bytes(), product['installed']
                report['products'].append(dict(step=name, **product))
        for name, identity in frozen['files'].items():
            assert pin(root / name) == identity, name
        assert pin(HERE / 'REBUILD_PLAN.json') == report['plan']
        report.update(status='PASS', all_sources_and_carriers_exact=True, all_frozen_inputs_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        (output / 'REPRODUCTION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        print(json.dumps({key: value for key, value in report.items() if key not in ['steps', 'products']}, sort_keys=True))


if __name__ == '__main__':
    main()
