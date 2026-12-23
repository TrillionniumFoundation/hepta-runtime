import hashlib,json,os,platform,stat,sys,time,traceback
from pathlib import Path
def require(x,m):
 if not x:raise ValueError(m)

def wire(x):return(json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()

def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}

def stamp(s):return(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def read(p,limit=32<<20,tool=False):
 p=Path(p);require(p.is_absolute()and p.resolve(strict=True)==p,"canonical file")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  s=os.fstat(fd);require(stat.S_ISREG(s.st_mode)and (s.st_nlink>=1 if tool else s.st_nlink==1)and not s.st_mode&0o022 and 0<=s.st_size<=limit,"bounded ordinary file: "+str(p));parts=[];left=s.st_size
  while left:
   b=os.read(fd,min(left,1<<20));require(b,"short read");parts.append(b);left-=len(b)
  require(not os.read(fd,1)and stamp(s)==stamp(os.fstat(fd))==stamp(p.lstat()),"file changed");return b"".join(parts),stamp(s)
 finally:os.close(fd)

def create(p,b):
 p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb")as f:require(f.write(b)==len(b),"short write");f.flush();os.fsync(f.fileno())
 require(read(p)[0]==b,"create readback");return {"path":str(p),**pin(b)}

def inventory(root,skip_git=False):
 require(root.is_absolute()and root.resolve(strict=True)==root,"canonical root");names=set()
 def fail(e):raise e
 for d,dirs,files in os.walk(root,followlinks=False,onerror=fail):
  base=Path(d)
  for n in list(dirs):
   require(stat.S_ISDIR((base/n).lstat().st_mode),"directory symlink")
   if skip_git and base==root and n==".git":dirs.remove(n)
  for n in files:
   p=base/n;require(stat.S_ISREG(p.lstat().st_mode),"nonordinary member");names.add(p.relative_to(root).as_posix())
 return names

def fence(root,expected,source=False):
 require(inventory(root,source)==set(expected),"complete file set: "+str(root));physical={}
 for n,r in sorted(expected.items()):
  raw,s=read(root/n);require(pin(raw)=={"bytes":r["bytes"],"sha256":r["sha256"]},"exact file bytes: "+n)
  if source:require(("100755"if s[2]&0o111 else"100644")==r["mode"]and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==r["blob"],"source mode or blob: "+n)
  physical[n]=s
 return physical

ROOT = Path('/Users/qianqi/hia-runtime7e6e-b0a7-arm-consumer-a79e-r1')
OUT = ROOT / 'mac-public-native-owner-r3'
RUNTIME = ROOT / 'Runtime'
CORE = Path('/Users/qianqi/hia-core-b0a7-clean-mac-a79e-r1/Core')
ROWS = {
    'runtime': (RUNTIME, ROOT / 'source-reconstruction-r1/RUNTIME_SOURCE_ROWS.json', 3117545,
                '36513bca630f895a533bea44cf78e77e7742d7d0c707e373dc95aca813915145'),
    'core': (CORE, CORE.parent / 'SOURCE_AFTER.json', 1179363,
             '5b1e8119de6f66029c0a31cc867ac06cf2e6060dd7832359e3ee7cf4054e995d'),
}


def selected_subjects():
    paths = {
        'observer': (ROOT/'mac-public-controls-r2/source/qualify_macos_private_public_subset.py', 41580, '6f9fa1d924cd6455482f45edf4228493f7cc5ba7ce1301d78302aaf3bec2bb8e'),
        'controls': (ROOT/'mac-public-controls-r2/REPORT.json', 3283, '0a802390d35faa13eb46f4fbfebfeec420b23bc0b23ad4c11d5894331bf10177'),
        'build': (ROOT/'mac-product-build-r1/REPORT.json', 10986, '8dc8ab68183b38f69e97c5aa1db91dab12fe812a79efc69f1ab18a9498343d1c'),
        'binary': (ROOT/'mac-product-build-r1/target/release/hepta-runtime', 25892080, '621238de2e2dafd64460439c2c938ba25845c9094bf881a717cbfa36ca69a081'),
    }
    subjects = {}
    for path, size, sha in paths.values():
        raw, identity = read(path)
        require(pin(raw) == {'bytes': size, 'sha256': sha}, 'exact original subject: ' + str(path))
        subjects[str(path)] = (raw, identity)
    controls = json.loads(subjects[str(paths['controls'][0])][0])
    require(controls['status'] == 'PASS' and controls['controls'] == 14 and controls['command']['returncode'] == 0
            and controls['command']['timeout_seconds'] == 20 and controls['direct_child_namespace_echild'] is True
            and controls['evidence_errors'] == [], 'actual original reader controls')
    return paths, subjects


def native_steps(run_bounded, report, paths):
    args = {'runtime-source': str(RUNTIME), 'runtime-rows': str(ROWS['runtime'][1]),
            'runtime-rows-sha256': ROWS['runtime'][3], 'runtime-commit': '7e6e30cd30f3b4b83286835e0a72ccb79e262d53',
            'runtime-tree': 'd323b3e4f12fe912954cba16463bbdf3381914b8', 'core-source': str(CORE),
            'core-rows': str(ROWS['core'][1]), 'core-rows-sha256': ROWS['core'][3],
            'core-commit': 'b0a7ad3ff2c01f1f68e4b03461c470bca355343b', 'core-tree': 'faeef7be357e82266abcccf92058d463ad46eb5e',
            'binary': str(paths['binary'][0]), 'binary-sha256': paths['binary'][2],
            'build-receipt': str(paths['build'][0]), 'build-receipt-sha256': paths['build'][2],
            'prefix': str(ROOT/'private-install-r3'), 'evidence': str(ROOT/'mac-public-native-r3')}
    require(not Path(args['prefix']).exists() and not Path(args['evidence']).exists(), 'new private native paths')
    argv = [sys.executable, '-I', '-B', str(paths['observer'][0])]
    for name, value in args.items():
        argv.extend(['--' + name, value])
    report['command'] = {'argv': argv, 'timeout_seconds': 240, 'cwd': str(RUNTIME)}
    report['observer_dispatches'] = 1
    result = run_bounded(argv, cwd=RUNTIME, timeout=240, stdout_limit=2000000, stderr_limit=2000000)
    report['command'].update(returncode=result.returncode, stdout=create(OUT/'native.stdout', result.raw_stdout),
                             stderr=create(OUT/'native.stderr', result.raw_stderr))
    raw, identity = read(Path(args['evidence'])/'REPORT.json')
    report['native_original_report'] = {'path': str(Path(args['evidence'])/'REPORT.json'), **pin(raw), 'identity': identity}
    native = json.loads(raw)
    require(result.returncode == 0 and native['schema'] == 'hepta.macos.private-public-subset.v3'
            and native['status'] == 'PASS' and native['qualified'] is True and native['cleanup_errors'] == [], 'actual finite public subset')
    require(all(native[k.replace('-', '_')] == args[k] for k in ('runtime-commit', 'runtime-tree', 'core-commit', 'core-tree')), 'same source pair')
    require(len(native['checks']) == 10 and all(c['passed'] is True for c in native['checks']), 'ten original native checks')
    require(len(native['controllers']) == 2 and all(c['returncode'] == 0 and c['original_popen_reaped'] is True
            for c in native['controllers']), 'both original controller epochs retired')
    for key in ('system_service_installed','ssh_authentication_qualified','remote_process_execution_qualified',
                'linux_manager_qualified','arm_hia_native_read_qualified','whole_worker_qualified','cross_boot_recovery_qualified',
                'full_runtime_release_qualified','authenticated_chatgpt_caller_isolation','automatic_effect_retry'):
        require(native[key] is False, 'finite native scope: ' + key)
    policy = [c for c in native['checks'] if c['name'] == 'remote execution remains disabled']
    require(len(policy) == 1 and policy[0]['detail']['reason'] == 'execution_policy_disabled'
            and policy[0]['detail']['fully_specified_request'] is True, 'actual complete-request policy refusal')
    report['native_finite_public_subset_checks_passed'] = True


"""Award the finite scope only after the original physical cleanup succeeds."""


def finalize_native_scope(report):
    report['native_finite_public_subset_qualified'] = (
        report.get('native_finite_public_subset_checks_passed') is True
        and report.get('status') == 'PASS'
        and report.get('evidence_errors') == []
        and report.get('direct_child_namespace_echild') is True
        and report.get('runtime_source_unchanged') is True
        and report.get('core_source_unchanged') is True
    )


def main():
    os.umask(0o077)
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated interpreter required')
    require(platform.system() == 'Darwin' and platform.machine() == 'arm64', 'actual ARM Mac required')
    OUT.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    states, subjects = {}, {}
    report = {'schema': 'hepta.audit.mac-public-native-original-owner.v3', 'status': 'STARTED',
              'observer_dispatches': 0, 'native_finite_public_subset_qualified': False,
              'original_failed_build_wrapper_reclassified': False, 'system_service_installed': False,
              'whole_release_qualified': False, 'native_worker_release_qualified': False,
              'source_pair': {'runtime': '7e6e30cd30f3b4b83286835e0a72ccb79e262d53',
                              'core': 'b0a7ad3ff2c01f1f68e4b03461c470bca355343b'},
              'evidence_errors': []}
    try:
        report['driver'] = create(OUT / 'DRIVER.py', sys.orig_argv[-1].encode())
        paths, subjects = selected_subjects()
        report['subjects'] = {name: {'path': name, **pin(raw), 'identity': ident} for name, (raw, ident) in subjects.items()}
        for name, (root, rows_path, size, sha) in ROWS.items():
            raw, identity = read(rows_path)
            require(pin(raw) == {'bytes': size, 'sha256': sha}, 'exact source rows')
            rows = json.loads(raw)
            physical = fence(root, rows, True)
            states[name] = (root, rows, physical, rows_path, raw, identity)
            report[name + '_source_before'] = create(OUT / (name.upper() + '_SOURCE_BEFORE.json'), wire(physical))
        capture_raw, _ = read(CORE / 'hepta/clang_capture.py')
        require(pin(capture_raw)['sha256'] == '9e57d955ec8456ebee4b78148c8542faaf3142f9521b17e171749ca7349733a7', 'original bounded capture')
        require(not any(n == 'hepta' or n.startswith('hepta.') for n in sys.modules), 'no ambient Core import')
        sys.path.insert(0, str(CORE))
        from hepta.clang_capture import run_bounded
        native_steps(run_bounded, report, paths)
        try:
            child = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            report['direct_child_namespace_echild'] = True
        else:
            raise ValueError('unreaped observer child: ' + repr(child))
        report['status'] = 'PASS'
    except BaseException as error:
        report['status'] = 'FAIL'
        report['error'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
        captured = getattr(error, 'capture', None)
        if captured is not None:
            report['capture_failure'] = {'returncode': captured.returncode,
                'stdout_total_bytes': captured.stdout_total_bytes, 'stderr_total_bytes': captured.stderr_total_bytes,
                'stdout': create(OUT / 'failed-capture.stdout', captured.stdout),
                'stderr': create(OUT / 'failed-capture.stderr', captured.stderr)}
    finally:
        for name, (root, rows, before, rows_path, raw, identity) in states.items():
            try:
                after = fence(root, rows, True)
                require(before == after and read(rows_path) == (raw, identity), 'full physical source changed')
                report[name + '_source_after'] = create(OUT / (name.upper() + '_SOURCE_AFTER.json'), wire(after))
                report[name + '_source_unchanged'] = True
            except BaseException as error:
                report['status'] = 'FAIL'; report['evidence_errors'].append(name + ': ' + repr(error))
        for name, expected in subjects.items():
            try:
                require(read(Path(name)) == expected, 'original subject changed')
            except BaseException as error:
                report['status'] = 'FAIL'; report['evidence_errors'].append(name + ': ' + repr(error))
        finalize_native_scope(report)
        report['elapsed_seconds'] = time.monotonic() - started
        output = create(OUT / 'REPORT.json', wire(report))
    print(json.dumps({'status': report['status'], 'report': output}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


raise SystemExit(main())
