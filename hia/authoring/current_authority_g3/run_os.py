#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the complete original OS gates after explicit current G3 packing admission.

The historical qualifier and its fixed packing report remain unchanged. This
separately Git-bound entry derives only their source/producer custody boundary.
Its two complete native test programs, all eleven groups and every original
process budget remain in the captured original qualifier.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import traceback
import types

HERE = 'authoring/current_authority_g3'
ORIGINAL = 'authoring/current_authority'
PINS = {
    'run_authority.py': {'bytes': 12434, 'sha256': '1252850d4d5b0145d66ee322b56b23a9bc169fd50590a5cfc2221b0b26cf905c'},
    'qualify_os.py': {'bytes': 17947, 'sha256': '3d411abb568690a8eb21037a4a015619c63dde9137296e27462875c6857feb3a'},
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read(path):
    path = Path(path).absolute()
    before = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda info: tuple(getattr(info, name) for name in fields)
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            'canonical complete OS author source required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'OS author changed before read')
        chunks, remaining = [], before.st_size + 1
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), 'OS author changed during read')
        return raw
    finally:
        os.close(fd)


def captured(name, path, raw, injected=None):
    require(name not in sys.modules, 'OS qualification module is already loaded: ' + name)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__dict__.update(injected or {})
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        if sys.modules.get(name) is module:
            del sys.modules[name]
        raise
    return module


def derive(raw):
    require(pin(raw) == PINS['qualify_os.py'], 'complete original OS qualifier differs')
    edits = [
        ('    output.mkdir(mode=0o700)\n',
         '    output.mkdir(mode=0o700)\n    current_driver_output_claimed(output)\n'
         '    selected_packing_report = current_selected_packing_report\n'),
        ('hepta.runtime.current-authority-os-candidate.v1',
         'hepta.runtime.current-authority-os-candidate.v2'),
        ('        require(pin(prior_raw) == PACK_REPORT, "independent actual native packing qualification differs")\n',
         '        require(pin(prior_raw) == selected_packing_report, "independent actual native packing qualification differs")\n'),
        ('                and qualified["qualification_author"]["commit"] == "b7e5157ca204019e5f0803b2db49c137ba4616b4",\n',
         '                and qualified["qualification_author"]["commit"] == current_selected_packing_producer,\n'),
        ('            compiler_profile=args.compiler_profile)\n',
         '            compiler_profile=args.compiler_profile,\n'
         '            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n'),
        ('        require(compiler.identity == qualified["compiler"] and pin(read(compiler.compiler)) == qualified["compiler_image"],\n'
         '                "actual current cold compiler differs from the qualified native packing")\n',
         '        packing_owner = current_admit_packing(compiler, prior, qualified, prior_raw)\n'),
        ('        records = list(qualified["members"].items())\n',
         '        records = list(packing_owner.capability_members.items())\n'),
        ('                    and pin(read(path.parent / "build.json")) == row["original_build_receipt"],\n',
         '                    and pin(read(original.parent / "build.json")) == row["original_build_receipt"],\n'),
        ('            for p in (path, original, source_path, image_path, path.parent / "build.json"):\n',
         '            for p in (path, original, source_path, image_path, original.parent / "build.json"):\n'),
        ('        put(graph, {"compiler_commit": compiler.identity["commit"], "compiler_sha256": compiler.compiler_sha256,\n',
         '        put(graph, {"schema": "hepta.runtime.current-authority-os-graph.v2",\n'
         '            "compiler_commit": compiler.identity["commit"], "compiler_custody": compiler.bootstrap(),\n'),
        ('            "profile": profile["members"], "candidate_only": True, "packing_qualification": PACK_REPORT})\n',
         '            "profile": profile["members"], "candidate_only": True, "packing_qualification": selected_packing_report})\n'),
        ('        pack_manifest, _, probe_record = packing.independent_compile(compiler, probe_source)\n',
         '        registry = compiler.authority_sources(output / "source-registry")\n'
         '        pack_manifest, probe_record = registry.fixture("os-loader-probe")\n'
         '        require(probe_record["source"] == pin(read(probe_source)),\n'
         '                "fixed original OS probe source differs from its registered current fixture")\n'),
        ('        put(probe, {"schema": "hepta.runtime.authority-loader-probe.v1", "target": "linux-x86_64",\n'
         '            "compiler_commit": compiler.identity["commit"], "compiler_sha256": compiler.compiler_sha256,\n',
         '        put(probe, {"schema": "hepta.runtime.authority-loader-probe.v2", "target": "linux-x86_64",\n'
         '            "compiler_commit": compiler.identity["commit"], "compiler_custody": compiler.bootstrap(),\n'),
        ('        def recheck():\n            compiler._recheck()\n',
         '        def recheck():\n            compiler._recheck()\n'
         '            packing_owner.recheck()\n            registry.recheck()\n'),
        ('                and row["compiler_dependency"] == compiler.identity, "packed native record tuple differs")\n',
         '                and row["compiler_dependency"] == qualified["compiler"], "packed native record tuple differs")\n'),
        ('            admitted_packing=PACK_REPORT, native_packing_layout=qualified["exact_original_layout"],\n',
         '            compiler_custody=compiler.bootstrap(), current_packing_admission=packing_owner.recheck(),\n'
         '            admitted_packing=selected_packing_report, native_packing_layout=qualified["exact_original_layout"],\n'),
    ]
    text = raw.decode()
    for before, after in edits:
        require(text.count(before) == 1, 'one complete original OS context required: ' + before[:100])
        text = text.replace(before, after, 1)
    restored = text
    for before, after in reversed(edits):
        require(restored.count(after) == 1, 'current OS inverse context differs')
        restored = restored.replace(after, before, 1)
    require(restored.encode() == raw, 'whole original OS source inverse differs')
    original_tree, derived_tree = ast.parse(raw), ast.parse(text)
    guards = lambda tree: [ast.dump(node, include_attributes=False) for node in ast.walk(tree)
                           if isinstance(node, (ast.Assert, ast.Raise))]
    require(guards(original_tree) == guards(derived_tree), 'original OS assert or raise changed')
    for name in ('author_identity', 'rebase_test', 'execute'):
        take = lambda tree: [ast.dump(node, include_attributes=False) for node in tree.body
                             if isinstance(node, ast.FunctionDef) and node.name == name]
        require(len(take(original_tree)) == 1 and take(original_tree) == take(derived_tree),
                'complete original OS function changed: ' + name)
    return text.encode(), {'schema': 'hepta.runtime.current-authority-os-source-relation.v1',
        'original': pin(raw), 'current': pin(text.encode()), 'edits': edits,
        'whole_original_source_inverse_exact': True, 'original_assert_and_raise_nodes_exact': True,
        'complete_original_test_rebase_and_process_functions_exact': True,
        'original_11_group_test_programs_preserved': True,
        'original_120_20_15_second_budgets_preserved': True,
        'historical_packing_constant_unchanged': True,
        'native_execution_inferred_from_source': False}


def run(args):
    author = Path(__file__).resolve().parents[2]
    runtime = args.runtime.resolve(strict=True)
    replay_path = author / HERE / 'run_authority.py'
    replay_raw = read(replay_path)
    require(pin(replay_raw) == PINS['run_authority.py'], 'complete current packing driver differs')
    replay = captured('_current_authority_os_original_replay', replay_path, replay_raw)
    originals = {name: read(author / ORIGINAL / name) for name in
                 ('qualify_images.py', 'qualify_packing.py', 'qualify_os.py')}
    serial_raw, serial_proof = replay.derive('serial', originals['qualify_images.py'])
    packing_raw, packing_proof = replay.derive('packing', originals['qualify_packing.py'])
    os_raw, os_proof = derive(originals['qualify_os.py'])
    claimed = []

    def claim(output):
        require(not claimed and output == args.output.absolute(), 'one owned original OS output required')
        claimed.append((output, output.stat().st_dev, output.stat().st_ino))

    support = captured('qualify_images', author / ORIGINAL / 'qualify_images.py', serial_raw)
    packing = captured('qualify_packing', author / ORIGINAL / 'qualify_packing.py', packing_raw)
    producer_root, prior_author = support.producer(args.producer_commit)
    require(producer_root == author, 'OS driver author root differs')
    selected = [HERE + '/run_os.py', HERE + '/os_packing_admission.py', HERE + '/run_authority.py']
    selected += [ORIGINAL + '/' + name for name in originals]
    author_rows = {name: support.git_file(author, args.producer_commit, name) for name in selected}
    author_captures = {author / name: read(author / name) for name in selected}
    compiler_path = runtime / 'scripts/public_current_member_compiler.py'
    compiler_raw = read(compiler_path)
    compiler_pin = support.git_file(runtime, args.expected_runtime_commit, 'scripts/public_current_member_compiler.py')
    sys.path.insert(0, str(runtime / 'scripts'))
    captured('public_current_member_compiler', compiler_path, compiler_raw)
    admission_path = author / HERE / 'os_packing_admission.py'
    admission_raw = author_captures[admission_path]
    admission = captured('_current_authority_os_packing_admission', admission_path, admission_raw)
    wanted = {'bytes': args.packing_report_bytes, 'sha256': args.packing_report_sha256}
    require(type(wanted['bytes']) is int and wanted['bytes'] > 0
            and re.fullmatch('[0-9a-f]{64}', wanted['sha256'])
            and re.fullmatch('[0-9a-f]{40}', args.packing_producer_commit),
            'explicit complete packing report and original author pins required')
    prior = []

    def admit(compiler, folder, report, raw):
        require(not prior, 'one preceding actual packing owner required')
        owner = admission.PackingAdmission(compiler, folder, report, raw,
            report_pin=wanted, producer_commit=args.packing_producer_commit,
            author=author, support=support, packing=packing, replay=replay)
        prior.append(owner)
        return owner

    injected = {'current_driver_output_claimed': claim,
        'current_selected_packing_report': wanted,
        'current_selected_packing_producer': args.packing_producer_commit,
        'current_admit_packing': admit}
    product = captured('_current_authority_os_derived', author / ORIGINAL / 'qualify_os.py', os_raw, injected)
    observed = {'schema': 'hepta.runtime.current-authority-os-g3-driver.v1', 'status': 'INCOMPLETE',
        'qualification_author': {**prior_author, 'current_driver_sources': author_rows},
        'actual_public_compiler_source': compiler_pin, 'selected_packing_report': wanted,
        'selected_packing_producer_commit': args.packing_producer_commit,
        'source_relations': {'qualify_images.py': serial_proof, 'qualify_packing.py': packing_proof,
                             'qualify_os.py': os_proof},
        'original_11_group_native_gate_reused': True, 'ordinary_profile_published': False,
        'whole_public_graph_current': False, 'production_activated': False}
    try:
        result = product.qualify(args)
        require(result['status'] == 'CURRENT_NATIVE_ORIGINAL_OS_11_GROUPS_PASS' and len(prior) == 1,
                'complete original OS native result required')
        prior_record = prior[0].recheck()
        require(all(read(path) == raw for path, raw in author_captures.items())
                and read(compiler_path) == compiler_raw
                and support.producer(args.producer_commit)[1] == prior_author,
                'actual OS driver, original inputs or public compiler changed')
        observed.update(status='PASS', original_qualification_status=result['status'],
            compiler_custody=result['compiler_custody'], runtime_source=result['runtime_source'],
            current_packing_admission=prior_record)
        return observed
    except BaseException:
        observed['error'] = traceback.format_exc()
        raise
    finally:
        if claimed:
            output, device, inode = claimed[0]
            require((output.stat().st_dev, output.stat().st_ino) == (device, inode),
                    'owned OS output replaced')
            for name, raw in (('qualify_images.py', serial_raw), ('qualify_packing.py', packing_raw),
                              ('qualify_os.py', os_raw)):
                with (output / ('executed-' + name)).open('xb') as stream:
                    stream.write(raw)
            with (output / 'CURRENT_OS_G3_DRIVER.json').open('xb') as stream:
                stream.write(support.encode(observed))


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'packing', 'output', 'g3-baseline', 'g3-generations'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree'):
        parser.add_argument('--expected-' + name, required=True)
    parser.add_argument('--producer-commit', required=True)
    parser.add_argument('--compiler-profile', required=True)
    parser.add_argument('--packing-producer-commit', required=True)
    parser.add_argument('--packing-report-sha256', required=True)
    parser.add_argument('--packing-report-bytes', type=int, required=True)
    result = run(parser.parse_args())
    print(json.dumps({'status': result['status'],
        'original_qualification_status': result['original_qualification_status']}), flush=True)


if __name__ == '__main__':
    main()
