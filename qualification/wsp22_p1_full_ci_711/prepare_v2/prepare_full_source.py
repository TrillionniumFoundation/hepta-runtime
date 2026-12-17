# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Prepare an isolated complete 711 tree and exercise its future short TMPDIR.

This owner never compiles or runs CI. It retains the original c6 checkout,
failed CI, product build, and all tools. Only the new, explicitly named root
and its temporary filesystem probes are written.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import stat
import sys
import time

ROOT = Path('/home/qq/wsp22_p1_full_ci_ef7f2d66edc9_v2')
CONTROLS = ROOT / 'prepare_controls'
OUT = ROOT / 'source_prepare_attempt_v1'
SOURCE = ROOT / 'source'
OLD = Path('/home/qq/wsp_f64_full_ci_20261216_5177_v3/qualification_attempt_v1')
TEMP = Path('/home/qq/w5p1')
HEAD = '711deab7dcbec77a1a750d7b28c5b074aad649e0'
TREE = 'f7d2998344340c596d44c984496e4340ee52ac50'
OLD_HEAD = 'c6e41dde28bf828823ee10dca7d09a13af836209'
OLD_TREE = 'b2f74989afa59b530c616415ab2c0ccdb759f019'
COMMON_SHA = '22804432703727c566367842f26d56897e3da2586568fad2f0e9c6b7ad956074'
OLD_MANIFEST = {'bytes': 3141801, 'sha256': 'cabbcf5a9160aebac13f24ec824853f2357217a5bb97c876a3254090d7f2fb3c'}
OLD_RESULT = {'bytes': 21583, 'sha256': 'f6ae56785316dc64f847f478c5f697ea452fe215cc19cb17dfd1ffd5d9cf34d6'}
OLD_COMPLETE = {'bytes': 320, 'sha256': 'baf895270d713e49291e52e5521990550ba16779d6a43993668e70f7536fec87'}
DISK_GATE = 30064771072
MEMORY_GATE = 12884901888
PREPARE_DISK_GATE = 6442450944
PREPARE_MEMORY_GATE = 2147483648


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def finish_runner(runner):
    finished = runner.finish()
    return {'adopted_descendants': list(runner.adopted),
            'finish_errors': list(runner.finish_errors),
            'all_descendants_reaped': runner.reaped is True,
            'finish_ok': finished is True and runner.reaped is True and not runner.finish_errors}


def main():
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, 'fixed control seal argument')
    need(Path(__file__).resolve().parent == CONTROLS and os.uname().nodename == 'ai395'
         and os.getuid() == 1000 and os.environ.get('HOME') == '/home/qq', 'fixed isolated host and owner')
    need(hashlib.sha256((CONTROLS / 'ci_control_common.py').read_bytes()).hexdigest() == COMMON_SHA,
         'original bounded subprocess owner')
    C = module('p1_prepare_common', CONTROLS / 'ci_control_common.py')
    seal = C.parse(C.identity(CONTROLS / 'SEAL.json', 131072, {'sha256': sys.argv[1]}, True)[1])
    need(seal['schema'] == 'wsp22-p1-complete-source-prepare-controls.v2', 'exact control schema')
    for name, wanted in seal['files'].items():
        C.identity(CONTROLS / C.safe_relative(name), 131072, wanted)
    config = C.parse(C.identity(CONTROLS / 'CONFIG.json', 65536, seal['files']['CONFIG.json'], True)[1])
    need(config['source_commit'] == HEAD and config['source_tree'] == TREE, 'published source pins')
    need(set(config['deltas']) == {'src/mcp/runtime/ssh_observation_pool.rs',
         'src/mcp/runtime/ssh_observation_initial_terminal.rs',
         'src/mcp/runtime/ssh_observation_initial_terminal_tests.rs',
         'tools/cloud-compute/router/hepta_compute.py'}, 'four complete c6-to-711 deltas')
    need(not SOURCE.exists() and not SOURCE.is_symlink(), 'new independent source destination')
    need(not OUT.exists() and not OUT.is_symlink(), 'one source preparation attempt')
    need(not TEMP.exists() and not TEMP.is_symlink() and TEMP.parent.resolve(strict=True) == TEMP.parent,
         'new short temporary namespace')
    os.umask(0o077)
    OUT.mkdir(mode=0o700)
    cpu = min(os.sched_getaffinity(0))
    C.initialize_owner(cpu, 120, 600, 1073741824, 4294967296)
    def deadline(*_):
        raise TimeoutError('fixed 600 second complete-source preparation owner')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(600)
    start = time.monotonic()
    runner = None
    report = {'schema': 'wsp22-p1-complete-source-prepare.v2', 'status': 'RUNNING', 'complete': False,
              'source_commit': HEAD, 'source_tree': TREE, 'original_source_commit': OLD_HEAD,
              'original_source_tree': OLD_TREE, 'control_seal_sha256': sys.argv[1],
              'model_calls': 0, 'CI_gates_run': 0, 'builds_run': 0, 'full_CI_pass_claimed': False,
              'original_source_modified': False, 'original_failure_modified': False,
              'copied_target_cache': False, 'automatic_retry': False, 'errors': [], 'runs': [],
              'original_initial_disk_bytes': DISK_GATE, 'original_initial_memory_bytes': MEMORY_GATE,
              'disk_unit_correction': '30064771072 bytes is 28 GiB; a prior summary incorrectly said 30 GiB',
              'future_short_TMPDIR': str(TEMP), 'temporary_probe_removed': False}
    original_identity = None
    temp_inode = None
    try:
        free = shutil.disk_usage(ROOT).free
        memory = C.memory_available()
        report['initial_resource_observation'] = {'free_disk_bytes': free, 'available_memory_bytes': memory}
        report['source_prepare_only_resource_contract'] = {
            'initial_free_disk_bytes': PREPARE_DISK_GATE,
            'initial_available_memory_bytes': PREPARE_MEMORY_GATE,
            'H_MemoryMax_bytes': 1073741824,
            'maximum_new_object_bytes': 1073741824,
            'maximum_tracked_source_bytes': 1073741824,
            'original_CI_admission_not_granted': True}
        need(free >= PREPARE_DISK_GATE and memory >= PREPARE_MEMORY_GATE,
             'bounded source preparation only; actual CI keeps its original byte-valued gate')
        manifest = C.parse(C.identity(OLD / 'PUBLIC_SOURCE_MANIFEST.original.json', 4194304, OLD_MANIFEST, True)[1])
        prior = C.parse(C.identity(OLD / 'RESULTS.json', 32768, OLD_RESULT, True)[1])
        completion = C.parse(C.identity(OLD / 'COMPLETE.json', 4096, OLD_COMPLETE, True)[1])
        need(prior['complete'] is False and prior['gates_completed'] == 6
             and prior['all_descendants_reaped'] is True and completion['complete'] is False
             and completion['all_descendants_reaped'] is True, 'preserved original unsuccessful c6 CI')
        sys.path.insert(0, str(CONTROLS))
        before_checker = module('p1_complete_old_checker', CONTROLS / 'check_checkout.original.py')
        after_checker = module('p1_complete_new_checker', CONTROLS / 'check_checkout.py')
        actual_old = before_checker.inspect(OLD / 'source')
        need(actual_old == manifest, 'every original c6 tracked byte and complete index')
        original_identity = {k: actual_old[k] for k in ('source_commit', 'source_tree', 'files', 'bytes', 'manifest_sha256')}
        report['original_source_before'] = original_identity
        env = {'HOME': '/home/qq', 'USER': 'qq', 'LOGNAME': 'qq', 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
               'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_NO_REPLACE_OBJECTS': '1',
               'GIT_OPTIONAL_LOCKS': '0', 'GIT_TERMINAL_PROMPT': '0', 'PYTHONDONTWRITEBYTECODE': '1'}
        runner = C.Runner(OUT, cpu, start + 570, env)
        git = ['/usr/bin/git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.autocrlf=false', '-c', 'gc.auto=0',
               '-c', 'credential.helper=', '-c', 'protocol.allow=never']
        runner.run('CLONE_ORIGINAL_OBJECTS', git + ['-c', 'protocol.file.allow=always', 'clone',
                   '--local', '--no-hardlinks', '--no-checkout', '--template=', str(OLD / 'source'), str(SOURCE)],
                   ROOT, 120, 110, 2147483648, True)
        runner.run('SET_NEW_ORIGIN', git + ['remote', 'set-url', 'origin',
                   'https://github.com/TrillionniumFoundation/hepta-runtime.git'], SOURCE, 15, 10, 1073741824, True)
        runner.run('FETCH_PUBLISHED_711', git + ['-c', 'protocol.https.allow=always', 'fetch',
                   '--depth=1', '--no-tags', 'origin', HEAD], SOURCE, 180, 170, 2147483648, True)
        runner.run('CHECKOUT_PUBLISHED_711', git + ['checkout', '--detach', HEAD], SOURCE, 120, 110, 2147483648, True)
        objects = SOURCE / '.git/objects'
        object_files = 0
        object_bytes = 0
        for path in objects.rglob('*'):
            st = path.lstat()
            need(not stat.S_ISLNK(st.st_mode), 'no object symlinks')
            if stat.S_ISREG(st.st_mode):
                need(st.st_uid == 1000 and st.st_nlink == 1, 'new independently owned Git object file')
                object_files += 1
                object_bytes += st.st_size
                need(object_files <= 100000 and object_bytes <= 1073741824, 'bounded independent object store')
        report['independent_object_store'] = {'regular_files': object_files, 'bytes': object_bytes,
                                               'hard_links': False, 'alternates': False}
        actual = after_checker.inspect(SOURCE)
        expected_old = {r['path']: r for r in actual_old['tracked_files']}
        expected_new = {r['path']: r for r in actual['tracked_files']}
        changed = sorted(name for name in set(expected_old) | set(expected_new)
                         if expected_old.get(name) != expected_new.get(name))
        need(changed == sorted(config['deltas']), 'only four published c6-to-711 file changes')
        for name, delta in config['deltas'].items():
            need(expected_old.get(name) == delta['before'], 'published delta preimage')
            need(expected_new.get(name) == delta['after'], 'published delta postimage')
        need(actual['files'] == 12087, 'complete 711 file set, not the earlier 756-input subset')
        report['public_source'] = {k: actual[k] for k in ('source_commit', 'source_tree', 'files', 'bytes', 'manifest_sha256')}
        report['public_source_manifest'] = C.save(OUT, 'PUBLIC_SOURCE_MANIFEST.json', C.canonical(actual))
        report['complete_four_file_delta'] = config['deltas']
        report['full_source_not_partial_build_closure'] = True
        TEMP.mkdir(mode=0o700)
        st = TEMP.lstat()
        temp_inode = (st.st_dev, st.st_ino)
        need(len(str(TEMP).encode()) <= 16 and st.st_uid == 1000, 'original short path bound')
        write_path = TEMP / 'write_probe'
        block = b'W' * 1048576
        with write_path.open('xb') as f:
            for _ in range(16):
                f.write(block)
            f.flush()
            os.fsync(f.fileno())
        observed = C.identity(write_path, 16777216)
        need(observed['bytes'] == 16777216, 'actual sixteen MiB short parent write')
        report['short_parent_write_probe'] = {**observed, 'bytes_written': observed['bytes'],
                                             'allocated_bytes': write_path.stat().st_blocks * 512}
        write_path.unlink()
        sparse = TEMP / 'sparse_probe'
        fd = os.open(sparse, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.ftruncate(fd, 68719476737)
            os.pwrite(fd, b'\0', 68719476736)
            os.fsync(fd)
        finally:
            os.close(fd)
        st = sparse.stat()
        need(st.st_size == 68719476737 and st.st_blocks * 512 <= 1048576, 'original sparse logical extent')
        with sparse.open('rb') as f:
            need(f.read(1) == b'\0', 'sparse head')
            f.seek(68719476736)
            need(f.read(2) == b'\0', 'sparse exact final byte')
        report['sparse_probe'] = {'logical_bytes': st.st_size, 'allocated_bytes': st.st_blocks * 512,
                                  'file_limit_bytes': resource.getrlimit(resource.RLIMIT_FSIZE)[0],
                                  'all_reads_bounded': True}
        sparse.unlink()
        control = str(TEMP) + '/' + 's' * (90 - len(str(TEMP).encode()) - 1)
        publication = control + '.0123456789abcdef'
        need(len(control.encode()) == 90 and len(publication.encode()) == 107, 'original socket byte boundaries')
        for path in (control, publication):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen(1)
            Path(path).unlink()
        report['socket_probe'] = {'control_bytes': 90, 'publication_bytes': 107, 'actual_bind_and_listen': True}
        need(not list(TEMP.iterdir()), 'only known temporary probe members')
        TEMP.rmdir()
        temp_inode = None
        report['temporary_probe_removed'] = True
        observed_old = before_checker.inspect(OLD / 'source')
        report['original_source_after'] = {k: observed_old[k] for k in original_identity}
        need(observed_old == actual_old, 'original c6 checkout and index unchanged')
        C.identity(OLD / 'RESULTS.json', 32768, OLD_RESULT)
        C.identity(OLD / 'COMPLETE.json', 4096, OLD_COMPLETE)
        report['final_resource_observation'] = {'free_disk_bytes': shutil.disk_usage(ROOT).free,
                                                'available_memory_bytes': C.memory_available()}
        report['original_byte_resource_gate_observed_at_end'] = (
            report['final_resource_observation']['free_disk_bytes'] >= DISK_GATE
            and report['final_resource_observation']['available_memory_bytes'] >= MEMORY_GATE)
        report['status'] = 'COMPLETE_711_SOURCE_AND_SHORT_FILESYSTEM_ADMISSION_NO_CI'
        report['complete'] = True
    except BaseException as exc:
        report['status'] = 'FAILED_SOURCE_PREPARATION_OR_ADMISSION_NO_RETRY'
        report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
    finally:
        signal.alarm(0)
        if runner is not None:
            try:
                finished = finish_runner(runner)
                report.update(finished)
                if not finished['finish_ok']:
                    report['complete'] = False
                    report['errors'].append({'type': 'RuntimeError', 'message': 'subprocess finish or reaping not confirmed'})
            except BaseException as exc:
                report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
                report['all_descendants_reaped'] = False
                report['complete'] = False
            report['runs'] = runner.rows
        else:
            report['all_descendants_reaped'] = True
            report['finish_errors'] = []
        if original_identity is not None:
            try:
                original_now = before_checker.inspect(OLD / 'source')
                report['original_source_finally'] = {k: original_now[k] for k in original_identity}
                need(report['original_source_finally'] == original_identity, 'original source custody on every exit')
                C.identity(OLD / 'RESULTS.json', 32768, OLD_RESULT)
                C.identity(OLD / 'COMPLETE.json', 4096, OLD_COMPLETE)
            except BaseException as exc:
                report['errors'].append({'type': type(exc).__name__, 'message': str(exc)[:2000]})
                report['complete'] = False
        if temp_inode is not None:
            # Never recursively clean an uncertain namespace after failure.
            report['retained_probe_directory'] = {'path': str(TEMP), 'original_device_inode': list(temp_inode)}
        report['wall_seconds'] = time.monotonic() - start
        if not report['complete']:
            report['status'] = 'FAILED_SOURCE_PREPARATION_OR_ADMISSION_NO_RETRY'
        result = C.save(OUT, 'RESULTS.json', C.canonical(report))
        C.save(OUT, 'COMPLETE.json', C.canonical({'schema': report['schema'], 'status': report['status'],
               'complete': report['complete'], 'result': result,
               'all_descendants_reaped': report['all_descendants_reaped']}))
        print(json.dumps({'status': report['status'], 'complete': report['complete'], 'result': result,
                          'errors': report['errors'], 'full_CI_gates_run': 0}, sort_keys=True), flush=True)
    return 0 if report['complete'] else 2


if __name__ == '__main__':
    sys.exit(main())
