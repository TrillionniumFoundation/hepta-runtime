#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact-source orchestration; unchanged native qualifiers own acceptance."""
import hashlib, json, os, platform, signal, stat, subprocess, sys, time, traceback
from pathlib import Path

OUT = Path('/home/qq/hia-runtime-helper-a205-66df-content-v3-r1')
SEED = Path('/home/qq/hia-runtime-helper-ordinary-a205-f5cf-v1/runtime')
RUNTIME = OUT / 'runtime'
RI = {'commit': '66dfd91b9447e1a858a914790bc7e2389d76ecd0', 'tree': '996e2ff8097421c20ffd885817b0035605c4b7b5'}
D3 = Path('/home/qq/hia-runtime-helper-a205-3f310-v2/compiler-d3')
DI = {'commit': 'd3e2c90173cf733e42b299d0c4274df4b593a12f', 'tree': '8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49'}
HEPTA = Path('/home/qq/hia-root-a205-cold/Hepta-main-03b2')
HI = {'commit': '03b2e88c5c4b512d72331cc9870909ef59ea5556', 'tree': 'fba47fd1fb257411a68c8f3f0ae3f29716151ae4'}
PYTHON = '/home/qq/hia-root-a205-cold/python31410-preparation-v1/distribution/bin/python3.14'
COLD = Path('/home/qq/hia-root-a205-cold/current-main-03b2-v1')
report = {'schema': 'hepta.runtime.current-helper-exact-source-run.v3', 'status': 'INCOMPLETE',
          'runtime': RI, 'steps': [], 'production_default_activated': False,
          'whole_runtime_replaced': False, 'historical_qualification_transferred': False,
          'qualification_profiles_published': False,
          'environment': {'driver_python': sys.version, 'qualification_python': PYTHON,
                          'uname': list(platform.uname())},
          'budgets': {'actor_seconds': 600, 'helper_seconds': 600, 'each_outer_collector_seconds': 1500}}

def require(value, message):
    if not value: raise RuntimeError(message)

def encode(value): return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
def pin(raw): return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def write_new(path, value):
    raw = value if type(value) is bytes else encode(value)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {'path': str(path), **pin(raw)}

def save():
    tmp = OUT / ('RUN.' + str(os.getpid()) + '.tmp')
    with tmp.open('wb') as stream:
        stream.write(encode(report)); stream.flush(); os.fsync(stream.fileno())
    os.replace(tmp, OUT / 'RUN.json')

def git(root, *args):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(root), *args], check=True,
                          capture_output=True, timeout=30).stdout

def capture(root, expected, label, frozen=False):
    require(root.is_absolute() and root.resolve(strict=True) == root, 'noncanonical source root')
    identity = {'commit': git(root, 'rev-parse', 'HEAD').decode().strip(),
                'tree': git(root, 'rev-parse', 'HEAD^{tree}').decode().strip()}
    require(identity == expected, 'source Git identity differs: ' + label)
    require(not git(root, 'status', '--porcelain=v1', '--untracked-files=all'), 'source is dirty: ' + label)
    records = {}
    for record in git(root, 'ls-tree', '-rz', 'HEAD').split(b'\0'):
        if not record: continue
        meta, raw_name = record.split(b'\t', 1); mode, kind, oid = meta.decode().split()
        name = raw_name.decode('utf-8'); path = root / name
        require(kind == 'blob' and mode in ('100644','100755') and not Path(name).is_absolute()
                and '..' not in Path(name).parts, 'unsupported source entry')
        before = path.lstat(); physical = stat.S_IMODE(before.st_mode)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and path.resolve(strict=True) == path,
                'source custody differs: ' + name)
        expected_mode = 0o755 if mode == '100755' else 0o644
        mode_ok = (not physical & ~expected_mode and (physical & 0o500) == (expected_mode & 0o500)) if frozen else physical == expected_mode
        require(mode_ok, 'source physical mode differs: ' + name)
        fields = ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        stamp = lambda info: tuple(getattr(info, field) for field in fields)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        digest = hashlib.sha256(); blob = hashlib.sha1(b'blob ' + str(before.st_size).encode() + b'\0'); total = 0
        try:
            require(stamp(os.fstat(fd)) == stamp(before), 'source changed before read: ' + name)
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk: break
                total += len(chunk); require(total <= before.st_size, 'source grew: ' + name)
                digest.update(chunk); blob.update(chunk)
            require(total == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                    and stamp(path.lstat()) == stamp(before), 'source changed during read: ' + name)
        finally: os.close(fd)
        require(blob.hexdigest() == oid, 'source Git bytes differ: ' + name)
        records[name] = {'bytes': total, 'sha256': digest.hexdigest(), 'git_blob': oid,
                         'git_mode': mode, 'physical_mode': physical, 'stamp': list(stamp(before))}
    require(records, 'empty source inventory')
    summary = {**identity, 'files': len(records), 'bytes': sum(r['bytes'] for r in records.values()),
               'inventory': write_new(OUT / (label + '.source.json'), records),
               'frozen_permission_subsets': frozen}
    report[label] = summary; save()
    print(json.dumps({'source_capture': label, **{k:summary[k] for k in ('commit','tree','files','bytes')}}), flush=True)
    return records

def terminate(proc):
    try: os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError: pass
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try: os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        proc.wait(timeout=3)

def execute(label, argv, timeout):
    stdout, stderr = OUT / (label + '.stdout'), OUT / (label + '.stderr')
    row = {'label': label, 'argv': argv, 'timeout_seconds': timeout, 'state': 'RUNNING'}
    report['steps'].append(row); save()
    print(json.dumps({'gate_started': label, 'timeout_seconds': timeout}), flush=True)
    started = time.monotonic(); proc = None
    try:
        with stdout.open('xb') as out, stderr.open('xb') as err:
            proc = subprocess.Popen(argv, cwd=OUT, stdout=out, stderr=err, start_new_session=True)
            row['pid'] = proc.pid; save()
            try: code = proc.wait(timeout=timeout)
            except BaseException: terminate(proc); raise
        row.update(state='COMPLETE', returncode=code)
    except subprocess.TimeoutExpired:
        row.update(state='TIMEOUT', returncode=proc.returncode if proc else None); raise
    except BaseException as exc:
        row.update(state='ERROR', error_type=type(exc).__name__, error=str(exc),
                   returncode=proc.returncode if proc else None); raise
    finally:
        row['wall_seconds'] = time.monotonic() - started
        for name, path in [('stdout',stdout),('stderr',stderr)]:
            if path.exists(): row[name] = {'path':str(path), **pin(path.read_bytes())}
        save(); print(json.dumps(row), flush=True)
    require(code == 0, label + ' returned ' + str(code))

def interrupted(signum, frame): raise InterruptedError('outer orchestration signal ' + str(signum))

before = {}; roots = []; exit_code = 1
os.umask(0o022)
signal.signal(signal.SIGTERM, interrupted); signal.signal(signal.SIGINT, interrupted)
try:
    require(OUT.resolve(strict=True) == OUT and (OUT / 'DRIVER.py').is_file(), 'exclusive prepared directory required')
    require(not RUNTIME.exists(), 'fresh Runtime checkout required')
    require(not any(n.startswith('HEPTA_HIA_') for n in os.environ), 'ambient finite profile refused')
    require(not any(n in os.environ for n in ('HIA_COMPILER_MODULE_V4_OUTPUT','HIA_COMPILER_MODULE_V5_OUTPUT')), 'ambient parent compiler output refused')
    execute('clone-runtime', ['git','clone','--no-hardlinks','--no-checkout','--depth','1','file://' + str(SEED),str(RUNTIME)],300)
    execute('fetch-runtime', ['git','-C',str(RUNTIME),'fetch','--no-tags','--depth','1','https://github.com/TrillionniumFoundation/hepta-runtime.git',RI['commit']],300)
    execute('checkout-runtime', ['git','-C',str(RUNTIME),'checkout','--detach',RI['commit']],300)
    roots = [('runtime',RUNTIME,RI,False),('legacy-compiler',D3,DI,False),('current-compiler',HEPTA,HI,True)]
    for label,path,identity,frozen in roots: before[label] = capture(path,identity,label + '-before',frozen)
    previous = RUNTIME / 'docs/qualification/runtime-integrated-a205/helper-3f310-v3/RUN.json'
    raw = previous.read_bytes()
    require(pin(raw) == {'bytes':7335,'sha256':'de7e2911476b7179083083c1dab90b66f21af49dd255fa46e18bc3752095f0d7'}, 'retained prior failure differs')
    old = json.loads(raw); require(old['status'] == 'FAIL' and old['steps'][-1]['returncode'] == 1,'prior failure missing')
    report['retained_prior_failure'] = {'path':str(previous),**pin(raw),'reused_for_current_qualification':False}
    execute('qualification-python',[PYTHON,'-I','-B','-c','import sys;print(sys.version)'],30)
    hia = RUNTIME / 'hia'; author = hia / 'authoring/current_service_helper_g3'
    execute('source-binding-check', [PYTHON, '-I', '-B', str(hia / 'authoring/current_service_source_a205_v8/integrate_source.py'), '--source', str(hia), '--check'], 300)
    execute('legacy-baseline',[PYTHON,'-I','-B',str(author / 'build_legacy_baseline.py'),
        '--runtime',str(hia),'--hepta',str(D3),'--output',str(OUT / 'legacy-baseline'),
        '--expected-runtime-commit',RI['commit'],'--expected-runtime-tree',RI['tree']],1500)
    bp = OUT / 'legacy-baseline/BASELINE.json'; br = bp.read_bytes(); baseline = json.loads(br)
    require(baseline.get('passed') is True and baseline.get('runtime') == RI, 'fresh same-tuple baseline did not pass')
    report['fresh_baseline'] = {'path':str(bp),**pin(br)}; save()
    execute('current-g3',[PYTHON,'-I','-B',str(author / 'qualify_service_helper_images_g3.py'),
        '--runtime',str(hia),'--hepta',str(HEPTA),'--cold',str(COLD / 'cold.json'),'--output',str(OUT / 'current-g3'),
        '--expected-runtime-commit',RI['commit'],'--expected-runtime-tree',RI['tree'],
        '--expected-hepta-commit',HI['commit'],'--expected-hepta-tree',HI['tree'],
        '--compiler-profile','native/public_hia_service_compiler_03b2_v2.json',
        '--g3-baseline',str(COLD / 'modular-chain'),'--g3-generations',str(COLD / 'recursive-bool-generations'),
        '--producer-commit',RI['commit'],'--reference-baseline',str(bp),'--reference-baseline-sha256',pin(br)['sha256']],1500)
    qp = OUT / 'current-g3/QUALIFICATION.json'; qr = qp.read_bytes(); qualified = json.loads(qr)
    require(qualified.get('passed') is True and qualified.get('runtime_source') == RI, 'exact current native qualification did not pass')
    pp = OUT / 'current-g3/current_service_helper_03b2e88c_g3_content_v3.json'; pr = pp.read_bytes(); profile = json.loads(pr)
    require(profile.get('qualification_runtime_source') == RI and profile.get('qualification_evidence') == pin(qr)
            and profile.get('schema') == 'hepta.runtime.current-service-helper-image-profile.v3'
            and profile.get('compiler', {}).get('schema') == 'hepta.runtime.current-helper-compiler-lineage.v3',
            'qualified candidate provenance or content identity differs')
    report['qualification'] = {'path':str(qp),**pin(qr)}
    report['qualified_candidate_profile'] = {'path':str(pp),**pin(pr)}
    exit_code = 0
except BaseException as exc:
    report['error'] = {'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
finally:
    after_errors = []
    for label,path,identity,frozen in roots:
        if label not in before: continue
        try:
            require(capture(path,identity,label + '-after',frozen) == before[label], 'complete source changed: ' + label)
        except BaseException as exc:
            after_errors.append({'source':label,'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()})
    if after_errors: report['source_terminal_errors'] = after_errors; exit_code = 1
    report['complete_source_terminal_unchanged'] = len(before) == 3 and not after_errors
    report['status'] = 'PASS' if exit_code == 0 else 'FAIL'; save()
    print(json.dumps({'status':report['status'],'report':str(OUT / 'RUN.json'),'runtime':RI,'exit_code':exit_code}),flush=True)
raise SystemExit(exit_code)
