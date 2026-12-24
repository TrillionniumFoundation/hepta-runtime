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

EXPECTED_FILES = json.loads("{\"SOURCE_RELATION.json\":{\"bytes\":1016,\"sha256\":\"01e2cc282ab0ec7997a3da19d78e2fb76fcc75db1a1cf6513d3c5404d51c24c5\"},\"qualify_macos_private_public_subset.py\":{\"bytes\":41617,\"sha256\":\"8771e11266c4fcd725f2257a460652c99e31f6f0c965b917395232f3aee5fdbe\"},\"test_mac_build_admission.py\":{\"bytes\":8881,\"sha256\":\"d1d04b9224e27f61460eac7e131ad1366bb4a11549d1fb54e1ec89ca9ea77276\"}}")

ROOT = Path('/Users/qianqi/hia-runtime6f5b66-b0a7-mac-a79e-r1')
OUT = ROOT / 'mac-public-controls-r1'
RUNTIME = ROOT / 'Runtime'
CORE = Path('/Users/qianqi/hia-core-b0a7-clean-mac-a79e-r1/Core')
ROWS = {
    'runtime': (RUNTIME, ROOT / 'source-reconstruction-r1/RUNTIME_SOURCE_ROWS.json', 3117775,
                'f7374cbb9a61395dc33a2c9f367547b3f7410d87632cdfd0388eee171835928a'),
    'core': (CORE, CORE.parent / 'SOURCE_AFTER.json', 1179363,
             '5b1e8119de6f66029c0a31cc867ac06cf2e6060dd7832359e3ee7cf4054e995d'),
}


def main():
    os.umask(0o077)
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated interpreter required')
    require(platform.system() == 'Darwin' and platform.machine() == 'arm64', 'actual ARM Mac required')
    OUT.mkdir(mode=0o700, exist_ok=False)
    (OUT / 'source').mkdir(mode=0o700)
    started = time.monotonic()
    states, subjects = {}, {}
    report = {'schema': 'hepta.audit.mac-public-build-reader-controls.v2', 'status': 'STARTED',
              'controls': 14, 'project_runtime_executed': False, 'native_mcp_executed': False,
              'source_pair': {'runtime': '6f5b66fe63ad880f38fa66ff71e668d1c72bef9b',
                              'core': 'b0a7ad3ff2c01f1f68e4b03461c470bca355343b'},
              'evidence_errors': []}
    try:
        report['driver'] = create(OUT / 'DRIVER.py', sys.orig_argv[-1].encode())
        payload_raw = sys.stdin.buffer.read((1 << 20) + 1)
        require(len(payload_raw) <= 1 << 20, 'source payload byte bound')
        report['input'] = create(OUT / 'INPUT.json', payload_raw)
        payload = json.loads(payload_raw)
        require(set(payload) == {'files'} and set(payload['files']) == set(EXPECTED_FILES), 'closed control source set')
        for name, wanted in EXPECTED_FILES.items():
            require('/' not in name and name not in ('.', '..'), 'source basename')
            row = payload['files'][name]
            require(set(row) == {'text', 'bytes', 'sha256'}, 'closed source row')
            raw = row['text'].encode()
            require(pin(raw) == wanted == {k: row[k] for k in ('bytes', 'sha256')}, 'fixed source bytes')
            create(OUT / 'source' / name, raw)
            subjects[name] = read(OUT / 'source' / name)
        report['source_files'] = EXPECTED_FILES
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
        argv = [sys.executable, '-I', '-B', str(OUT / 'source/test_mac_build_admission.py')]
        report['command'] = {'argv': argv, 'timeout_seconds': 20, 'cwd': str(OUT / 'source')}
        result = run_bounded(argv, cwd=OUT / 'source', timeout=20, stdout_limit=1000000, stderr_limit=1000000)
        report['command'].update(returncode=result.returncode,
            stdout=create(OUT / 'controls.stdout', result.raw_stdout),
            stderr=create(OUT / 'controls.stderr', result.raw_stderr))
        require(result.returncode == 0 and b'Ran 14 tests' in result.raw_stderr and
                result.raw_stderr.rstrip().endswith(b'OK') and b'skipped=' not in result.raw_stderr, 'fourteen build and execution policy reader controls must pass')
        try:
            child = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            report['direct_child_namespace_echild'] = True
        else:
            raise ValueError('unreaped control child: ' + repr(child))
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
                require(read(OUT / 'source' / name) == expected, 'control source changed')
            except BaseException as error:
                report['status'] = 'FAIL'; report['evidence_errors'].append(name + ': ' + repr(error))
        report['elapsed_seconds'] = time.monotonic() - started
        output = create(OUT / 'REPORT.json', wire(report))
    print(json.dumps({'status': report['status'], 'report': output}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


raise SystemExit(main())
