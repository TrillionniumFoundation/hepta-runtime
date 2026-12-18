#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact-source orchestration of the ordinary qualified helper route."""
import hashlib, json, os, platform, signal, stat, subprocess, sys, time, traceback
from pathlib import Path
OUT = Path('/home/qq/hia-runtime-helper-ordinary-a205-17b-content-v3-r1')
SEED = Path('/home/qq/hia-runtime-helper-a205-66df-content-v3-r1/runtime')
RUNTIME = OUT / 'runtime'
RI = {'commit': '17b655c42f2b6c06eed118d12d8e0dd7896eeea6', 'tree': '21745b67a0a957c31bf5f3677355968c9cfb659b'}
HEPTA = Path('/home/qq/hia-root-a205-cold/Hepta-main-03b2')
HI = {'commit': '03b2e88c5c4b512d72331cc9870909ef59ea5556', 'tree': 'fba47fd1fb257411a68c8f3f0ae3f29716151ae4'}
PYTHON = '/home/qq/hia-root-a205-cold/python31410-preparation-v1/distribution/bin/python3.14'
COLD = Path('/home/qq/hia-root-a205-cold/current-main-03b2-v1')
report = {'schema': 'hepta.runtime.ordinary-helper-exact-source-run.v1', 'status': 'INCOMPLETE',
          'runtime': RI, 'steps': [], 'production_default_activated': False,
          'whole_runtime_replaced': False, 'historical_qualification_transferred': False,
          'qualification_profiles_published': False,
          'environment': {'driver_python': sys.version, 'qualification_python': PYTHON,
                          'uname': list(platform.uname())},
          'budgets': {'actor_seconds': 600, 'helper_seconds': 600, 'outer_collector_seconds': 1500}}
QUALIFIER = b'#!/usr/bin/env python3\n# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0\n"""Exercise the ordinary source-bound helper selection and original builder."""\nimport argparse\nimport hashlib\nimport json\nimport os\nfrom pathlib import Path\nimport subprocess\nimport sys\nimport traceback\nimport types\n\n\ndef require(value, message):\n    if not value:\n        raise ValueError(message)\n\n\ndef pin(raw):\n    return {\'bytes\': len(raw), \'sha256\': hashlib.sha256(raw).hexdigest()}\n\n\ndef write(path, value):\n    with path.open(\'x\') as stream:\n        json.dump(value, stream, sort_keys=True, indent=2)\n        stream.write(\'\\n\')\n\n\ndef qualify(args):\n    root = args.runtime.resolve(strict=True)\n    output = args.output.absolute()\n    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), \'fresh ordinary output required\')\n    output.mkdir(mode=0o700)\n    expected = {\'commit\': args.runtime_commit, \'tree\': args.runtime_tree}\n    def git(*words):\n        return subprocess.check_output([\'git\', \'--no-replace-objects\', \'-C\', str(root), *words], timeout=30)\n    require({\'commit\': git(\'rev-parse\', \'HEAD\').decode().strip(),\n             \'tree\': git(\'rev-parse\', \'HEAD^{tree}\').decode().strip()} == expected\n            and not git(\'status\', \'--porcelain=v1\', \'--untracked-files=all\'), \'exact clean Runtime source required\')\n    prefix = git(\'rev-parse\', \'--show-prefix\').decode().strip()\n    sys.path.insert(0, str(root / \'scripts\'))\n    from public_current_member_compiler import CurrentPublicCompiler, read\n    name = \'scripts/public_hia_service_build.py\'\n    raw = read(root / name)\n    require(raw == git(\'show\', \'HEAD:\' + prefix + name), \'ordinary selector differs from Git\')\n    ordinary = types.ModuleType(\'_captured_ordinary_service_build\')\n    ordinary.__file__ = str(root / name)\n    exec(compile(raw, str(root / name), \'exec\', dont_inherit=True), ordinary.__dict__)\n    require(read(root / name) == raw, \'ordinary selector changed during execution\')\n    report = {\'schema\': \'hepta.runtime.ordinary-current-helper-qualification.v2\', \'passed\': False,\n              \'runtime_source\': expected, \'actual_ordinary_selector\': {\'path\': name, **pin(raw)},\n              \'scope\': {\'component\': \'linux-service-status-helper\', \'ordinary_component_construction\': True,\n                        \'public_route_qualified\': False, \'installed_service_activated\': False,\n                        \'whole_runtime_replaced\': False, \'historical_qualification_transferred\': False}}\n    try:\n        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, output / \'compiler\',\n            expected_runtime_commit=args.runtime_commit, expected_runtime_tree=args.runtime_tree,\n            expected_hepta_commit=args.hepta_commit, expected_hepta_tree=args.hepta_tree,\n            compiler_profile=args.compiler_profile,\n            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n        require(type(compiler) is CurrentPublicCompiler and compiler._v2 is True\n                and compiler.runtime_tuple == expected and len(compiler.binding[\'sources\']) == 3528,\n                \'complete named current Runtime compiler required\')\n        profile, selected = ordinary.load_selected_helper_profile(root, compiler, args.helper_profile)\n        require(selected == {\'path\': args.helper_profile, \'bytes\': 17685,\n                            \'sha256\': \'db333b3da403530f274c4b94ab846591933715b6291c31cd01d660c793dfeab2\'},\n                \'original actual qualified profile identity differs\')\n        require(profile[\'qualification_runtime_source\'] == {\n            \'commit\': \'66dfd91b9447e1a858a914790bc7e2389d76ecd0\',\n            \'tree\': \'996e2ff8097421c20ffd885817b0035605c4b7b5\'}, \'profile qualification provenance was rewritten\')\n        helper = ordinary.selected_service_helper(root, compiler)\n        require(helper.SELF == \'scripts/public_current_service_helper_g3.py\', \'wrong ordinary helper branch\')\n        refusals = []\n        for rejected in (None, \'native/current_service_helper_unbound.json\',\n                         \'native/current_service_helper_03b2e88c_g3.json\'):\n            try:\n                helper.build_current_service_helper(root, compiler, output, helper_image_profile=rejected)\n            except ValueError as error:\n                require(not (output / \'public-service-helper-current\').exists()\n                        and compiler.manifests == {}, \'refused selection launched a helper stage\')\n                refusals.append({\'selection\': rejected, \'type\': type(error).__name__, \'message\': str(error),\n                                 \'helper_stage_started\': False})\n            else:\n                raise ValueError(\'ordinary helper accepted an unqualified selection\')\n        binary, built = helper.build_current_service_helper(root, compiler, output,\n                                                          helper_image_profile=args.helper_profile)\n        require(built[\'status\'] == \'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS\'\n                and built[\'runtime_source\'] == expected and built[\'source_binding\'] == pin(compiler.binding_raw)\n                and built[\'fresh_module_compiles\'] == built[\'runtime_hia_image_instances\'] == 8\n                and built[\'reused_native_images\'] == 0\n                and built[\'qualified_current_helper_image_profile\'] == selected\n                and built[\'all_original_native_qualification_bodies_executed\'] is True,\n                \'ordinary construction did not execute its complete actual stages\')\n        results = {key: item[\'result\'] for key, item in built[\'stages\'][\'helper\'][\'qualifications\'].items()}\n        images = helper.image_owner(compiler)\n        require(images.qualifications(results) == profile[\'qualification\'], \'ordinary native qualification domain differs\')\n        require(results[\'policy\'][\'observations_sha256\'] == profile[\'qualification_results\'][\'policy\'][\'observations_sha256\']\n                and results[\'observation\'][\'files\'] == profile[\'qualification_results\'][\'observation\'][\'files\'],\n                \'ordinary original observations differ from the actual qualified baseline\')\n        require(pin(read(binary)) == profile[\'current\'][\'helper\'] == built[\'executable\'], \'whole ordinary executable differs\')\n        require(len(built[\'processes\']) == 2 and all(item[\'returncode\'] == 0 for item in built[\'processes\']),\n                \'both original ordinary stages must finish successfully\')\n        compiler._recheck()\n        require(read(root / name) == raw and ordinary.load_selected_helper_profile(root, compiler, args.helper_profile)\n                == (profile, selected), \'ordinary selection changed before terminal readback\')\n        report.update(passed=True, source_binding=pin(compiler.binding_raw), selected_profile=selected,\n            retained_qualification_runtime=profile[\'qualification_runtime_source\'], qualification=profile[\'qualification\'],\n            refusal_controls=refusals, executable=pin(read(binary)), original_stage_deadlines_seconds=[600, 600],\n            build=built, ordinary_route_selection_executed=True)\n    except BaseException:\n        report[\'error\'] = traceback.format_exc()\n        raise\n    finally:\n        write(output / \'ORDINARY_QUALIFICATION.json\', report)\n    print(json.dumps({\'passed\': report[\'passed\'], \'runtime_source\': expected,\n                      \'qualification\': report[\'qualification\'], \'scope\': report[\'scope\']}), flush=True)\n\n\ndef main():\n    os.umask(0o022)\n    parser = argparse.ArgumentParser(description=__doc__)\n    for name in (\'runtime\', \'hepta\', \'cold\', \'output\', \'g3-baseline\', \'g3-generations\'):\n        parser.add_argument(\'--\' + name, type=Path, required=True)\n    for name in (\'runtime-commit\', \'runtime-tree\', \'hepta-commit\', \'hepta-tree\', \'compiler-profile\', \'helper-profile\'):\n        parser.add_argument(\'--\' + name, required=True)\n    qualify(parser.parse_args())\n\n\nif __name__ == \'__main__\':\n    main()\n'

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
    write_new(OUT / 'qualify_ordinary.py', QUALIFIER)
    report['qualification_author'] = pin(QUALIFIER); save()
    execute('clone-runtime', ['git','clone','--no-hardlinks','--no-checkout','--depth','1','file://' + str(SEED),str(RUNTIME)],300)
    execute('fetch-runtime', ['git','-C',str(RUNTIME),'fetch','--no-tags','--depth','1','https://github.com/TrillionniumFoundation/hepta-runtime.git',RI['commit']],300)
    execute('checkout-runtime', ['git','-C',str(RUNTIME),'checkout','--detach',RI['commit']],300)
    roots = [('runtime',RUNTIME,RI,False),('current-compiler',HEPTA,HI,True)]
    for label,path,identity,frozen in roots: before[label] = capture(path,identity,label + '-before',frozen)
    execute('qualification-python',[PYTHON,'-I','-B','-c','import sys;assert sys.version_info[:3] == (3,14,10);print(sys.version)'],30)
    hia = RUNTIME / 'hia'
    execute('complete-source-binding',[PYTHON,'-I','-B',str(hia / 'authoring/current_service_source_a205_v9/integrate_source.py'),'--source',str(hia),'--check'],300)
    author_path = str(OUT / 'qualify_ordinary.py')
    bootstrap = 'import sys\n__file__=' + repr(author_path) + '\nsys.argv[0]=__file__\nexec(compile(' + repr(QUALIFIER) + ',__file__,"exec",dont_inherit=True),globals())\n'
    execute('ordinary-current-g3',[PYTHON,'-I','-B','-c',bootstrap,
        '--runtime',str(hia),'--hepta',str(HEPTA),'--cold',str(COLD / 'cold.json'),'--output',str(OUT / 'ordinary'),
        '--runtime-commit',RI['commit'],'--runtime-tree',RI['tree'],
        '--hepta-commit',HI['commit'],'--hepta-tree',HI['tree'],
        '--compiler-profile','native/public_hia_service_compiler_03b2_v2.json',
        '--helper-profile','native/current_service_helper_03b2e88c_g3_content_v3.json',
        '--g3-baseline',str(COLD / 'modular-chain'),'--g3-generations',str(COLD / 'recursive-bool-generations')],1500)
    qp = OUT / 'ordinary/ORDINARY_QUALIFICATION.json'; qr = qp.read_bytes(); qualified = json.loads(qr)
    require(qualified.get('passed') is True and qualified.get('runtime_source') == RI,
            'ordinary construction did not qualify this exact Runtime')
    require(qualified['ordinary_route_selection_executed'] is True
            and qualified['original_stage_deadlines_seconds'] == [600, 600]
            and len(qualified['refusal_controls']) == 3
            and qualified['scope']['whole_runtime_replaced'] is False
            and qualified['scope']['historical_qualification_transferred'] is False,
            'ordinary qualification coverage or scope differs')
    report['qualification'] = {'path':str(qp),**pin(qr)}
    report['ordinary_qualification_summary'] = qualified['qualification']
    report['retained_profile_provenance'] = qualified['retained_qualification_runtime']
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
    report['complete_source_terminal_unchanged'] = len(before) == 2 and not after_errors
    report['status'] = 'PASS' if exit_code == 0 else 'FAIL'; save()
    print(json.dumps({'status':report['status'],'report':str(OUT / 'RUN.json'),'runtime':RI,'exit_code':exit_code}),flush=True)
raise SystemExit(exit_code)
