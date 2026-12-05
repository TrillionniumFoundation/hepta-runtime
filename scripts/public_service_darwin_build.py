# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the complete source-bound Apple helper construction as a separate input.

This is an explicit cross-target artifact admission. It re-verifies the HIA and
re-emits its IR against the exact compiler source, but does not call retained
Apple object bytes a fresh Linux/B3 compilation or a Darwin selfhost result.
The Linux graph and its original fresh construction gates remain independent.
"""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import zipfile

HERE = 'authoring/service_status_darwin_v1'
ARCHIVE = {'bytes': 951314, 'sha256': 'bab2b7410b41d6420ee48e7ac77d2d86cbfca77b64284d0ff5a133f830bc16e8'}
HELPER = {'bytes': 69912, 'sha256': '496797265d89741c20845c94058a27724bc313b24b677fa8dd503b3e3a2ddbbb'}
COMPILER = '6056b159a3a9201017976f9f2d6b37910c72ac51'
TREE = 'a3d699cde5b15f9621f379b6d00d80045a63bc05'
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {'bytes': len(raw), 'sha256': SHA(raw)}
ENC = lambda obj: (json.dumps(obj, sort_keys=True, indent=2) + '\n').encode()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_regular(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, 'Darwin input must not use symlinks')
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'Darwin input must be an owned regular file')
    raw = path.read_bytes()
    after = path.lstat()
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    require(stamp(before) == stamp(after), 'Darwin input changed during read')
    return raw


def module_at(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def admit(runtime, compiler, archive, output):
    runtime, compiler = Path(runtime).resolve(strict=True), Path(compiler).resolve(strict=True)
    archive, output = Path(archive).absolute(), Path(output).absolute()
    require(not output.exists(), 'Darwin admission output must be fresh')
    git = lambda *args: subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(compiler), *args])
    require(git('rev-parse', 'HEAD').decode().strip() == COMPILER
            and git('rev-parse', 'HEAD^{tree}').decode().strip() == TREE
            and git('status', '--porcelain=v1', '--untracked-files=no') == b'', 'Darwin compiler identity differs')
    raw_archive = read_regular(archive)
    require(PIN(raw_archive) == ARCHIVE, 'complete independently executed Apple construction differs')
    output.mkdir(parents=True, mode=0o700)
    with zipfile.ZipFile(archive) as z:
        manifest = json.loads(z.read('ARCHIVE_MANIFEST.json'))
        require(len(manifest) == 259 and len(z.infolist()) == 260
                and set(z.namelist()) == set(manifest) | {'ARCHIVE_MANIFEST.json'}, 'complete Apple artifact domain differs')
        for name, expected in manifest.items():
            p = PurePosixPath(name)
            require(not p.is_absolute() and '..' not in p.parts and str(p) == name, 'unsafe Apple artifact name')
            require(PIN(z.read(name)) == {k: expected[k] for k in ('bytes', 'sha256')}, 'Apple artifact differs: ' + name)
        build = json.loads(z.read('owner-build-v3/BUILD.json'))
        require(build['status'] == 'DARWIN_NATIVE_HELPER_BUILD_PASS'
                and build['host']['system'] == 'Darwin' and build['host']['machine'] == 'arm64'
                and build['application_policy'] == 'HIA'
                and build['mechanical_os_owner'] == 'explicit C/libSystem adapter'
                and build['full_selfhost_darwin_qualified'] is False, 'Apple construction scope differs')
        binary = z.read('owner-build-v3/service-status-darwin')
        require(PIN(binary) == HELPER and build['executable_sha256'] == HELPER['sha256']
                and build['executable_bytes'] == HELPER['bytes'], 'actual Apple executable differs')
        sources = {}
        for name in ('owner.c', 'build_owner.py', 'macho_boundary.py'):
            path = runtime / HERE / name
            raw = read_regular(path)
            require(raw == z.read('owner-source-v3/' + name) and PIN(raw) == build['source'][name],
                    'Apple owner source differs: ' + name)
            sources[str(path.relative_to(runtime))] = PIN(raw)
        emitter_path = runtime / HERE / 'emit_macho.py'
        emitter_raw = read_regular(emitter_path)
        require(emitter_raw == z.read('construction-v3/source/emit_macho.py'), 'Apple emitter source differs')
        sources[str(emitter_path.relative_to(runtime))] = PIN(emitter_raw)
        sys.path.insert(0, str(runtime / HERE))
        emitter = module_at(emitter_path, 'public_darwin_borrowed_emitter')
        owner = module_at(runtime / HERE / 'build_owner.py', 'public_darwin_owner_inspector')
        require(owner.inspect_executable(binary) == build['inspection'], 'actual Apple executable layout differs')
        emitted = {}
        for name in ('command', 'controller', 'observation'):
            stem = 'service_status_darwin_' + name
            path = runtime / 'native' / (stem + '.hepta')
            source = read_regular(path)
            require(source == z.read('construction-v1/inputs/' + stem + '.hepta'), 'actual Apple HIA source differs')
            ir, receipt = emitter.emit(source, compiler)
            old_ir = z.read('construction-v1/inputs/' + stem + '.ll')
            require(ir == old_ir, 're-emitted complete Apple IR differs')
            old_receipt = json.loads(z.read('construction-v1/inputs/' + stem + '.emission.json'))
            require(all(old_receipt[k] == value for k, value in receipt.items()), 'Apple IR admission differs')
            row = build['components'][name]
            require(row['source_sha256'] == SHA(source) and row['original_llvm_sha256'] == SHA(ir)
                    and row['symbol_alias_inverse_exact'] is True, 'Apple linked HIA provenance differs')
            linked = z.read('owner-build-v3/' + name + '.ll')
            before = b'@f0('
            after = ('@service_hia_' + name + '(').encode()
            require(ir.count(before) == 1 and ir.replace(before, after, 1) == linked
                    and linked.count(after) == 1 and linked.replace(after, before, 1) == ir,
                    'complete Apple symbol alias inverse differs')
            require(SHA(linked) == row['linked_llvm_sha256']
                    and SHA(z.read('owner-build-v3/' + name + '.o')) == row['object_sha256'],
                    'actual Apple physical object differs')
            sources[str(path.relative_to(runtime))] = PIN(source)
            (output / (stem + '.hepta')).write_bytes(source)
            (output / (stem + '.ll')).write_bytes(ir)
            emitted[name] = receipt
        require(all(row['returncode'] == 0 and row['timeout_seconds'] == 30 for row in build['commands']),
                'original Apple compiler/linker/code-sign check failed')
        qualified = json.loads(z.read('owner-qualification-v2/RESULT.json'))
        require(qualified['status'] == 'ACTUAL_DARWIN_HIA_HELPER_ORIGINAL_PASS'
                and qualified['passed_cases'] == len(qualified['cases']) == 9
                and all(row['passed'] is True for row in qualified['cases'])
                and qualified['executable_sha256'] == HELPER['sha256']
                and qualified['public_ssh_route_qualified'] is False
                and qualified['full_selfhost_darwin_qualified'] is False, 'actual Apple component execution differs')
    require(read_regular(archive) == raw_archive
            and all(PIN(read_regular(runtime / name)) == expected for name, expected in sources.items()),
            'Apple construction inputs changed during admission')
    require(git('status', '--porcelain=v1', '--untracked-files=no') == b'', 'Apple compiler source changed')
    executable = output / 'service-status-darwin'
    executable.write_bytes(binary)
    executable.chmod(0o700)
    (output / 'SOURCE_CONSTRUCTION.zip').write_bytes(raw_archive)
    report = {'schema': 'hepta.runtime.public-service-darwin.source-artifact-admission.v1',
        'status': 'SOURCE_BOUND_DARWIN_NATIVE_ARTIFACT_PASS', 'archive': ARCHIVE,
        'source_inputs': sources, 'source_inputs_unchanged': True,
        'executable': HELPER, 'source_compiler': {'commit': COMPILER, 'tree': TREE},
        'all_complete_physical_artifacts_read': 259, 'verified_ir_reemitted': emitted,
        'runtime_hia_image_instances': 3, 'fresh_linux_b3_compiles': 0,
        'fresh_apple_compiles_in_this_admission': 0, 'admitted_apple_hia_objects': 3,
        'original_mac_component_cases': 9, 'mechanical_os_owner': 'explicit C/libSystem adapter',
        'old_linux_target_gate_unchanged': True, 'full_selfhost_darwin_qualified': False,
        'public_route_qualified': False, 'whole_runtime_replaced': False}
    (output / 'BUILD.json').write_bytes(ENC(report))
    return executable, report


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'archive', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    _, result = admit(args.runtime, args.hepta, args.archive, args.output)
    print(json.dumps(result, sort_keys=True))
