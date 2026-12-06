#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Additional source custody around the unchanged original 26-test builder.

This qualifies the original reference tests only. It is not a comparison of
foreign Rust unwind against the raw native worker ABI.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import tomllib
import traceback
from types import ModuleType

SUPPORT = '834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60'
FILES = {
    'build_pool_validation_oracle.py': 'df33b5a6541347bd8ff969635c75569ac8a103180c6d6bb592d0130b47f7b507',
    'build_pool_profile_oracle.py': 'de613b2963ef9c530819506efa6320ab51157fc3f33cc17618c80d4c0e2996e6',
    'pool_validation_original_Cargo.toml': 'e9f50e9576154adc8f5656daed1f16f0d077172ab6210929d9f2a5a0edd859b8',
    'pool_validation_original_Cargo.lock': '75c1cfcf5e9e51e8139989256a8c2ffbc64f7e9f1bcb841304878eee56739d18',
}
SHA = lambda b: hashlib.sha256(b).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'source', 'support', 'rust-toolchain', 'output', 'temporary'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    for name, value in vars(a).items():
        setattr(a, name, value.absolute() if name in ('output', 'temporary') else value.resolve(strict=True))
    a.output.mkdir(mode=0o700)
    os.umask(0o022)
    tmp = a.temporary
    tmp.mkdir(mode=0o700)
    os.environ['TMPDIR'] = str(tmp)
    raw = a.support.read_bytes()
    assert SHA(raw) == SUPPORT
    support = ModuleType('core_reference_test_custody')
    support.__file__ = str(a.support)
    exec(compile(raw, str(a.support), 'exec', dont_inherit=True), support.__dict__)
    guard = support.Guard()
    commands = support.Commands(a.output, guard)
    report = dict(schema='hepta.runtime.pool-core-original-test-reference.v1', status='FAIL',
                  native_comparison_qualified=False, foreign_unwind_on_raw_workers_qualified=False,
                  public_pool_qualified=False, whole_runtime_qualified=False)
    started = time.monotonic()
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        for path in (Path(__file__), a.support, Path(sys.executable).resolve(strict=True)):
            guard.capture(path)
        texts = {}
        for name, digest in FILES.items():
            raw = guard.capture(a.source / 'retained' / name)
            assert SHA(raw) == digest
            assert guard.capture(a.runtime / 'tests/hia_native/public_process_observation' / name) == raw
            texts[name] = raw
        path = a.source / 'retained/build_pool_validation_oracle.py'
        original = support.module('complete_original_validation_test_builder', path, texts[path.name])
        for name, digest in original.AUTHORITY.items():
            assert SHA(guard.capture(a.runtime / 'src/mcp/runtime' / name)) == digest
        rustc, cargo = (a.rust_toolchain / 'bin' / name for name in ('rustc', 'cargo'))
        versions = {}
        for name, tool in (('rustc', rustc), ('cargo', cargo)):
            version = commands.run(name + '-version', [tool, '--version', '--verbose'], timeout=30).decode()
            assert '1.95.0' in version
            versions[name] = dict(path=str(tool), identity=support.pin(guard.capture(tool)), version=version)
        assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in versions['rustc']['version']
        actual = commands.run('rust-sysroot', [rustc, '--print', 'sysroot'], timeout=30).decode().strip()
        assert Path(actual).resolve(strict=True) == a.rust_toolchain
        for directory in (a.rust_toolchain / 'lib', a.rust_toolchain / 'lib/rustlib/x86_64-unknown-linux-gnu/lib'):
            for file in directory.iterdir():
                if file.is_file():
                    guard.capture(file.resolve(strict=True))
        guard.tree(a.rust_toolchain / 'lib/rustlib/src/rust/library')
        assert os.environ.get('CARGO_BUILD_JOBS') == '1'
        for name in tuple(os.environ):
            assert not (name.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_')) or name in
                ('RUSTFLAGS', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_ENCODED_RUSTFLAGS', 'RUSTC_BOOTSTRAP')) or not os.environ[name], name
        compiled, original_commands, metadata = [], [], None
        invoke = original.command

        def observed_command(argv, cwd, env, stem):
            nonlocal metadata
            if not compiled:
                assert argv[0] == str(cargo) and argv[1:6] == ['test', '--locked', '--offline', '--no-run', '--message-format=json']
                assert env['RUSTC'] == str(rustc) and env['RUSTUP_TOOLCHAIN'] == '1.95.0'
                assert Path(env['CARGO_TARGET_DIR']) == a.output / 'original/target'
                for name in ('Cargo.toml', 'Cargo.lock'):
                    assert guard.capture(cwd / name) == texts['pool_validation_original_' + name]
                guard.tree(cwd / 'src')
                config_dirs = [p / '.cargo' for p in (cwd, *cwd.parents)]
                config_dirs.append(Path(os.environ.get('CARGO_HOME', str(Path.home() / '.cargo'))))
                for directory in config_dirs:
                    for name in ('config', 'config.toml'):
                        p = directory / name
                        if os.path.lexists(p):
                            data = tomllib.loads(guard.capture(p).decode())
                            assert not set(data) & {'profile', 'target', 'env'}
                            assert not set(data.get('build', {})) & {'rustc', 'rustc-wrapper', 'rustc-workspace-wrapper', 'rustflags', 'target'}
                        else:
                            guard.absent(p)
                metadata = json.loads(commands.run('original-locked-metadata',
                    [cargo, 'metadata', '--locked', '--offline', '--format-version', '1'], cwd=cwd, env=env, timeout=180))
                for package in metadata['packages']:
                    p = Path(package['manifest_path']).resolve(strict=True)
                    guard.tree(p.parent) if package.get('source') else guard.capture(p)
                assert guard.capture(cwd / 'Cargo.lock') == texts['pool_validation_original_Cargo.lock']
                compiled.append(True)
            else:
                guard.capture(Path(argv[0]))
            row = invoke(argv, cwd, env, stem)
            for suffix in ('.stdout', '.stderr', '.json'):
                guard.capture(stem.with_suffix(suffix))
            assert json.loads(stem.with_suffix('.json').read_bytes()) == row
            original_commands.append(row)
            return row

        original.command = observed_command
        sys.argv = [str(path), '--runtime', str(a.runtime), '--rust-toolchain', str(a.rust_toolchain),
                    '--output', str(a.output / 'original')]
        original.main()
        original_report = json.loads(guard.capture(a.output / 'original/REPORT.json'))
        assert original_report['status'] == 'PASS' and original_report['test_count'] == 26
        assert original_report['original_methods_unchanged'] is True
        assert original_report['configuration_stub_always_refuses'] is True
        guard.tree(a.output / 'original/target')
        binary = Path(original_report['executable']['path'])
        guard.capture(binary, {k: original_report['executable'][k] for k in ('bytes', 'sha256')})
        assert len(original_commands) == 3
        assert [original_report[k] for k in ('compile', 'listing', 'tests')] == original_commands
        support.write(a.output / 'ADDITIONAL_COMMANDS.json', commands.rows)
        assert json.loads(guard.capture(a.output / 'ADDITIONAL_COMMANDS.json')) == commands.rows
        guard.recheck()
        report.update(status='PASS',original_report=original_report,original_build_methods_whole_bytes_unchanged=True,
                      original_commands=original_commands,actual_locked_packages=metadata,
                      compiler=versions,stdlib_complete_source_bound=True,
                      temporary_root=str(tmp),
                      scope='all unchanged original profile and retained validation tests; original configuration fixture still always refuses',
                      test_count=26,inputs=guard.identities(),all_inputs_terminal_reread=True)
    except BaseException:
        report['traceback'] = traceback.format_exc()
        raise
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        support.write(a.output / 'RESULT.json', report)
        print(json.dumps(dict(status=report['status'],test_count=report.get('test_count'),elapsed=report['elapsed_seconds'])),flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
