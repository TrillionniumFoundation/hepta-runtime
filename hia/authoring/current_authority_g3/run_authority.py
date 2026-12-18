#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run unchanged authority semantic gates with explicit current G3 custody.

This independently Git-bound author derives only the compiler/custody adapters
of the original serial or packing qualifier. Every original semantic guard,
test body, count and process budget remains in that complete original source.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import traceback
import types

HERE = 'authoring/current_authority_g3'
ORIGINAL = 'authoring/current_authority'
PINS = {
    'qualify_images.py': {'bytes': 19900, 'sha256': 'c39344587890d58e51dd6d5cb922d13453c773f5fc65943a3e2a9a7abad721c1'},
    'qualify_packing.py': {'bytes': 19751, 'sha256': '4d1e28db30710c881b374c97bf129e0d90db1eaee54b22aca175b1bc8ced2400'},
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
            'canonical complete qualifier source required')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'qualifier source changed before read')
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk); remaining -= len(chunk)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), 'qualifier source changed during read')
        return raw
    finally:
        os.close(fd)


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def captured(name, path, raw, injected=None):
    require(name not in sys.modules, 'qualification module is already loaded: ' + name)
    value = types.ModuleType(name); value.__file__ = str(path)
    value.__dict__.update(injected or {})
    sys.modules[name] = value
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    except BaseException:
        if sys.modules.get(name) is value:
            del sys.modules[name]
        raise
    return value


def derive(role, raw):
    require(role in ('serial', 'packing'), 'only the complete serial and packing gates are admitted')
    filename = 'qualify_images.py' if role == 'serial' else 'qualify_packing.py'
    require(pin(raw) == PINS[filename], 'complete original authority qualifier differs')
    edits = [
        ('    output.mkdir(mode=0o700)\n',
         '    output.mkdir(mode=0o700)\n    current_driver_output_claimed(output)\n'),
        ('            compiler_profile=args.compiler_profile)\n',
         '            compiler_profile=args.compiler_profile,\n'
         '            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n'),
        ('        profile.update(compiler_commit=compiler.identity["commit"], compiler_sha256=compiler.compiler_sha256)\n',
         '        profile["compiler_commit"] = compiler.identity["commit"]\n'
         '        del profile["compiler_sha256"]\n'),
        ('        def recheck():\n            compiler._recheck()\n',
         '        def recheck():\n            compiler._recheck()\n            registry.recheck()\n'),
    ]
    if role == 'serial':
        edits += [
            ('import copy\n', 'import copy\nfrom contextlib import ExitStack\n'),
            ('hepta.runtime.current-authority-serial-candidate.v1', 'hepta.runtime.current-authority-serial-candidate.v2'),
            ('        fixture, fixture_open, fixture_record = build_fixture(compiler, root / REFERENCE / FIXTURE)\n',
             '        registry = compiler.authority_sources(output / "source-registry")\n'
             '        profile = registry.candidate(manifests)\n'
             '        fixture, fixture_record = registry.fixture("serial-entropy")\n'
             '        def fixture_open(path, *, manifest_sha256):\n'
             '            require(Path(path) == fixture and pin(read(fixture))["sha256"] == manifest_sha256,\n'
             '                    "registered current entropy fixture differs")\n'
             '            require(str(fixture) in registry.products, "current entropy source registration differs")\n'
             '            return compiler.open_module(fixture)\n'),
            ('        require(restored == original_profile, "authority profile changed outside current image identities")\n',
             '        for key in ("compiler_custody", "compiler_custody_sha256", "compiler_mode"):\n'
             '            del restored[key]\n'
             '        require(restored == original_profile, "authority profile changed outside current image identities")\n'),
            ('            compiler_image=pin(read(compiler.compiler)), original_inputs=inputs,\n',
             '            compiler_custody=compiler.bootstrap(), original_inputs=inputs,\n'),
            ('                if path == fixture:\n'
             '                    return fixture_open(path, manifest_sha256=manifest_sha256)\n'
             '                require(path in manifests, "unregistered actual authority manifest")\n'
             '                return compiler.open_module(path)\n',
             '                require(path in batch_by_path and path not in used_batch,\n'
             '                        "unregistered or repeated actual authority batch member")\n'
             '                used_batch.add(path)\n'
             '                return batch_by_path[path]\n'),
            ('            body.run(types.SimpleNamespace(source_root=view, manifest=graph, fixture_manifest=fixture,\n'
             '                output=output / label, source_pins_sha256=None))\n',
             '            batch_paths = tuple(fixture if index == 7 else path\n'
             '                                for index, path in enumerate(manifests))\n'
             '            with ExitStack() as mapped_members:\n'
             '                batch = compiler.open_modules(batch_paths)\n'
             '                for member in batch:\n'
             '                    mapped_members.callback(member.close)\n'
             '                batch_by_path = dict(zip(batch_paths, batch, strict=True))\n'
             '                used_batch = set()\n'
             '                body.run(types.SimpleNamespace(source_root=view, manifest=graph, fixture_manifest=fixture,\n'
             '                    output=output / label, source_pins_sha256=None))\n'
             '                require(used_batch == set(batch_paths), "incomplete actual authority loading batch")\n'),
        ]
    else:
        edits += [
            ('hepta.runtime.current-authority-packing-candidate.v1', 'hepta.runtime.current-authority-packing-candidate.v2'),
            ('        original_profile = json.loads(captured[REFERENCE + "/" + support.PROFILE])\n'
             '        packer_source, relation = derive_packer(captured[REFERENCE + "/" + PACKER], original_profile, profile)\n'
             '        generated = output / "generated/current_authority_packer.hepta"\n'
             '        put(generated, packer_source)\n'
             '        put(output / "PACKER_SOURCE_RELATION.json", relation)\n',
             '        registry = compiler.authority_sources(output / "source-registry")\n'
             '        registered = [output / row["manifest"] for row in members]\n'
             '        manifest, packer_record, generated, relation, profile = registry.packer(registered)\n'
             '        packer_source = read(generated)\n'
             '        put(output / "PACKER_SOURCE_RELATION.json", relation)\n'),
            ('        manifest, opener, packer_record = independent_compile(compiler, generated)\n',
             '        opener = lambda: registry.open(manifest)\n'),
            ('        with opener() as packer:\n'
             '            code, entire_output, workspace = packer.invoke_raw(frame, output_capacity=8 << 20,\n'
             '                workspace_capacity=1 << 20, output_fill=0xcc, workspace_fill=0xa7)\n',
             '        observed_packer_calls, builder_packer_calls = 0, 0\n'
             '        packing_pid = os.getpid()\n'
             '        with opener() as packer:\n'
             '            original_packer_entry = packer._entry\n'
             '            def observed_packer_entry(*arguments):\n'
             '                nonlocal observed_packer_calls\n'
             '                observed_packer_calls += 1\n'
             '                return original_packer_entry(*arguments)\n'
             '            packer._entry = observed_packer_entry\n'
             '            builder_packer_calls += 1\n'
             '            code, entire_output, workspace = packer.invoke_raw(frame, output_capacity=8 << 20,\n'
             '                workspace_capacity=1 << 20, output_fill=0xcc, workspace_fill=0xa7)\n'
             '        require(observed_packer_calls == builder_packer_calls == 1 and os.getpid() == packing_pid,\n'
             '                "initial complete packer call observation differs")\n'),
            ('        inspection = layout.validate_authority_layout(executable, frame, profile, provenance)\n',
             '        inspection = layout.validate_authority_layout(executable, frame, profile, provenance)\n'
             '        initial_pack_call = {"pid": packing_pid, "code": code,\n'
             '            "input_sha256": pin(frame)["sha256"], "output_sha256": pin(entire_output)["sha256"],\n'
             '            "workspace_sha256": pin(workspace)["sha256"], "layout": inspection,\n'
             '            "packer_manifest_sha256": pin(read(manifest))["sha256"],\n'
             '            "complete_observed_packer_calls": observed_packer_calls,\n'
             '            "builder_packer_calls": builder_packer_calls, "scope": "initial-complete-pack-only"}\n'
             '        put(output / "pack/call.json", initial_pack_call)\n'),
            ('            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, compiler_image=pin(read(compiler.compiler)),\n',
             '            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, compiler_custody=compiler.bootstrap(),\n'),
            ('            executable=pin(executable), exact_original_layout=inspection, mutations=mutations,\n',
             '            executable=pin(executable), exact_original_layout=inspection, mutations=mutations,\n'
             '            initial_pack_call=initial_pack_call, complete_initial_pack_buffers_retained=True,\n'),
        ]
    text = raw.decode()
    for before, after in edits:
        require(text.count(before) == 1, 'one complete original qualifier context required: ' + before[:100])
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, 'current qualifier inverse context differs')
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, 'whole original qualifier source inverse differs')
    # The only added refusal protects the registered fixture path. Preserve every
    # original Assert/Raise body exactly and in the original order.
    guards = lambda source: [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
                            if isinstance(node, (ast.Assert, ast.Raise))]
    require(guards(text) == guards(raw), 'original qualifier assertion/refusal body changed')
    return text.encode(), {'schema': 'hepta.runtime.current-authority-qualifier-source-relation.v1',
        'role': role, 'original': pin(raw), 'current': pin(text.encode()), 'edits': edits,
        'whole_original_source_inverse_exact': True, 'all_original_assert_and_raise_nodes_exact': True,
        'original_native_counts_and_budgets_unchanged': True,
        'original_test_bodies_unchanged': True, 'native_execution_inferred_from_source': False}


def run(args):
    author = Path(__file__).resolve().parents[2]
    selected = ['qualify_images.py'] + (['qualify_packing.py'] if args.role == 'packing' else [])
    originals = {name: read(author / ORIGINAL / name) for name in selected}
    derived = {name: derive('serial' if name == 'qualify_images.py' else 'packing', raw)
               for name, raw in originals.items()}
    claimed = []
    def claim(output):
        require(not claimed and output == args.output.absolute(), 'one original output claim required')
        claimed.append((output, output.stat().st_dev, output.stat().st_ino))
    support = captured('qualify_images', author / ORIGINAL / 'qualify_images.py',
        derived['qualify_images.py'][0], {'current_driver_output_claimed': claim})
    _, prior_author = support.producer(args.producer_commit)
    author_files = [HERE + '/run_authority.py'] + [ORIGINAL + '/' + name for name in selected]
    author_rows = {name: support.git_file(author, args.producer_commit, name) for name in author_files}
    captures = {author / name: read(author / name) for name in author_files}
    runtime = args.runtime.resolve(strict=True)
    compiler_path = runtime / 'scripts/public_current_member_compiler.py'
    compiler_raw = read(compiler_path)
    compiler_pin = support.git_file(runtime, args.expected_runtime_commit, 'scripts/public_current_member_compiler.py')
    sys.path.insert(0, str(runtime / 'scripts'))
    captured('public_current_member_compiler', compiler_path, compiler_raw)
    product = support
    if args.role == 'packing':
        product = captured('_current_authority_g3_packing', author / ORIGINAL / 'qualify_packing.py',
            derived['qualify_packing.py'][0], {'current_driver_output_claimed': claim})
    observed = {'schema': 'hepta.runtime.current-authority-g3-driver.v1', 'role': args.role,
        'status': 'INCOMPLETE', 'qualification_author': {**prior_author, 'current_driver_sources': author_rows},
        'actual_public_compiler_source': compiler_pin, 'source_relations': {name: row[1] for name, row in derived.items()},
        'original_gates_reused': True, 'new_default_profile_published': False, 'production_activated': False}
    try:
        result = product.qualify(args)
        require(all(read(path) == raw for path, raw in captures.items())
                and read(compiler_path) == compiler_raw
                and support.producer(args.producer_commit)[1] == prior_author,
                'actual current qualifier inputs changed')
        observed.update(status='PASS', original_qualification_status=result['status'],
            compiler_custody=result['compiler_custody'], runtime_source=result['runtime_source'])
        return observed
    except BaseException:
        observed['error'] = traceback.format_exc()
        raise
    finally:
        if claimed:
            output, device, inode = claimed[0]
            require((output.stat().st_dev, output.stat().st_ino) == (device, inode), 'owned qualifier output replaced')
            for name, row in derived.items():
                with (output / ('executed-' + name)).open('xb') as stream:
                    stream.write(row[0])
            with (output / 'CURRENT_G3_DRIVER.json').open('xb') as stream:
                stream.write(encode(observed))


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=('serial', 'packing'), required=True)
    for name in ('runtime', 'hepta', 'cold', 'output', 'g3-baseline', 'g3-generations'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree'):
        parser.add_argument('--expected-' + name, required=True)
    parser.add_argument('--producer-commit', required=True)
    parser.add_argument('--compiler-profile', required=True)
    result = run(parser.parse_args())
    print(json.dumps({'status': result['status'], 'role': result['role'],
        'original_qualification_status': result['original_qualification_status']}), flush=True)


if __name__ == '__main__':
    main()
