"""One isolated locked/offline reader build; no actual-checkpoint invocation."""
from pathlib import Path
import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

from owned_cleanup import cleanup_owned


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def inventory(source, names):
    out = {}
    for name in names:
        p = source / name
        st = p.stat()
        assert p.is_file() and not p.is_symlink() and st.st_nlink == 1
        b = p.read_bytes()
        after = p.stat()
        assert (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) == (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        out[name] = {'bytes': len(b), 'sha256': sha(b)}
    return out


def cleanup_process(process):
    if process is None:
        return {'pid': None, 'started': False, 'reaped': False, 'errors': []}
    return cleanup_owned(SimpleNamespace(process=process))


def main():
    os.umask(0o022)
    source = Path(__file__).resolve().parents[2]
    root = source.parent
    raw_plan = (root / 'BUILD_PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(raw_plan) == sys.argv[1]
    plan = json.loads(raw_plan)
    assert inventory(source, plan['source_inputs']) == plan['source_inputs']
    out = root / 'build-output'
    out.mkdir(mode=0o700, exist_ok=False)
    start = time.monotonic()
    deadline = start + plan['internal_seconds']
    result = {'schema': 'hepta.fit53-all-cost-reader-build.v1', 'status': 'RUNNING',
              'plan_sha256': sha(raw_plan), 'commands': [], 'actual_checkpoint_calls': 0,
              'synthetic_unit_tests': True, 'full_runtime_compiled': False,
              'gpu_used': False, 'production_deployment': False}
    current = None
    freeze = None
    try:
        mem = {row.split(':')[0]: int(row.split()[1]) * 1024 for row in Path('/proc/meminfo').read_text().splitlines()}
        result['mem_available_before'] = mem['MemAvailable']
        result['disk_free_before'] = shutil.disk_usage(root).free
        result['pressure_before'] = Path('/proc/pressure/memory').read_text()
        assert mem['MemAvailable'] >= plan['minimum_mem_available_bytes']
        assert result['disk_free_before'] >= plan['minimum_disk_free_bytes']
        full = next(row for row in result['pressure_before'].splitlines() if row.startswith('full '))
        assert float(dict(x.split('=') for x in full.split()[1:])['avg10']) <= 2
        env = os.environ.copy()
        env.update(plan['environment'])
        cwd = source / plan['reader_directory']
        for command in plan['commands']:
            label, argv = command['label'], command['argv']
            result['running_label'] = label
            (out / 'RESULT.json').write_bytes(encoded(result))
            before = time.monotonic()
            remaining = deadline - before
            assert remaining > 0
            stdout_path, stderr_path = out / (label + '.stdout'), out / (label + '.stderr')
            cleanup = None
            error = None
            with stdout_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
                try:
                    current = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr)
                    code = current.wait(timeout=remaining)
                except BaseException as exc:
                    error = repr(exc)
                    raise
                finally:
                    cleanup = cleanup_process(current)
                    code = current.returncode if current is not None else None
                    result['commands'].append({'label': label, 'argv': argv, 'exit_code': code,
                        'wall_seconds': time.monotonic() - before, 'first_error': error, 'cleanup': cleanup})
                    current = None
            entry = result['commands'][-1]
            for name, p in [('stdout', stdout_path), ('stderr', stderr_path)]:
                b = p.read_bytes()
                entry[name] = {'bytes': len(b), 'sha256': sha(b), 'path': str(p)}
            assert code == 0, label
            assert cleanup['reaped'] and not cleanup['errors'], label
            if label == 'format':
                freeze = inventory(source, plan['source_inputs'])
                raw = encoded(freeze)
                (out / 'FORMATTED_SOURCE_MANIFEST.json').write_bytes(raw)
                result['formatted_source_manifest_sha256'] = sha(raw)
                compiled = {name: freeze[name] for name in plan['compiled_input_paths']}
                raw = encoded(compiled)
                (out / 'COMPILED_SOURCE_MANIFEST.json').write_bytes(raw)
                result['compiled_source_manifest_sha256'] = sha(raw)
            elif freeze is not None:
                assert inventory(source, freeze) == freeze
        assert freeze is not None
        identity_source = (cwd / 'src/source_identity.rs').read_text()
        names = re.findall(r'"(src/mcp/weight_semantic/[^"]+)"', identity_source)
        assert len(names) == len(set(names)) == 16
        digest = hashlib.sha256(b'hepta.fit53-reference-all-cost-reader-source.v1\0')
        for name in names:
            b = (source / name).read_bytes()
            digest.update(len(name.encode()).to_bytes(8, 'little')); digest.update(name.encode())
            digest.update(len(b).to_bytes(8, 'little')); digest.update(b)
        identity = {'implementation_sha256': digest.hexdigest(), 'named_source_count': len(names),
                    'named_sources': {name: freeze[name] for name in names}}
        (out / 'READER_IDENTITY.json').write_bytes(encoded(identity))
        binary = root / 'target/release/fit53-fixed-reference-all-cost-reader'
        b = binary.read_bytes()
        result['binary'] = {'path': str(binary), 'bytes': len(b), 'sha256': sha(b)}
        result['reader_identity'] = identity
        assert (root / 'BUILD_PLAN.json').read_bytes() == raw_plan
        assert inventory(source, freeze) == freeze
        result.update(status='PASS', source_unchanged_during_compilation=True)
    except BaseException as exc:
        result.update(status='FAIL', error=repr(exc), traceback=traceback.format_exc())
    finally:
        if current is not None:
            result['final_cleanup'] = cleanup_process(current)
        result['wall_seconds'] = time.monotonic() - start
        used = resource.getrusage(resource.RUSAGE_CHILDREN)
        result['children_rusage'] = {'user': used.ru_utime, 'system': used.ru_stime, 'maxrss_kib': used.ru_maxrss}
        result['disk_free_after'] = shutil.disk_usage(root).free
        (out / 'RESULT.json').write_bytes(encoded(result))
        print(json.dumps({k: result.get(k) for k in ['status', 'running_label', 'error', 'wall_seconds', 'binary']}, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
