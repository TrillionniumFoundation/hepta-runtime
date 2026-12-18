"""Explicit fresh authority serial/packing qualification orchestration.

This driver never implements HIA semantics. It preserves the Git-bound
qualifiers and their original native deadlines, records full child streams,
and claims a new exclusive output directory before starting any subprocess.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import traceback

os.umask(0o022)
RUNTIME, TREE, AUTHOR, OUTPUT = sys.argv[1:]
assert all(re.fullmatch('[0-9a-f]{40}', value) for value in (RUNTIME, TREE, AUTHOR))
out = Path(OUTPUT)
assert out.is_absolute() and out.parent.resolve(strict=True) == out.parent
out.mkdir(mode=0o700)
PYTHON = '/home/qq/hia-root-a205-cold/full-ci-prerequisites-v1/venv/bin/python'
HEPTA = '/home/qq/hia-root-a205-cold/Hepta-main-03b2'
CHAIN = '/home/qq/hia-root-a205-cold/requalified-origin-03b2-a205-v2'
SEED = '/home/qq/hia-runtime-source-successor-a205-v11/repository'
ORIGIN = 'https://github.com/TrillionniumFoundation/hepta-runtime.git'
repo, author = out / 'repository', out / 'author-repository'
pin = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
record = {'schema': 'hia-current-authority-serial-driver.v1', 'status': 'RUNNING',
    'original_driver': {'bytes': 6810, 'sha256': '1542e1e70035345fd3129349a9b658e98cf1c34cd4561d8006638f4268a1f68f'},
    'runtime_commit': RUNTIME, 'runtime_tree': TREE, 'author_commit': AUTHOR,
    'hepta_commit': '03b2e88c5c4b512d72331cc9870909ef59ea5556',
    'hepta_tree': 'fba47fd1fb257411a68c8f3f0ae3f29716151ae4',
    'pid': os.getpid(), 'parent_pid': os.getppid(), 'pgid': os.getpgid(0),
    'commands': [], 'original_child_deadline_seconds': 60,
    'original_compiler_owner_budgets': {'wall': 20, 'cpu': 10, 'cleanup': 3},
    'prior_failed_run_retained': '/home/qq/hia-current-service-a205-v2/authority-native-bac61407-03b2-r3',
    'actual_stages_selected': ['serial'], 'serial_replay_executed': False,
    'prior_public166_job_unchanged': '1a288656269-774e-4c5a',
    'production_activated': False, 'whole_public_runtime_qualified': False}


def publish():
    data = (json.dumps(record, indent=2, sort_keys=True) + '\n').encode()
    temporary = out / 'DRIVER_REPORT.tmp'
    with temporary.open('wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(out / 'DRIVER_REPORT.json')


def command(label, argv, deadline):
    start = time.monotonic()
    item = {'label': label, 'command': argv, 'timeout_seconds': deadline,
            'started': False, 'timed_out': False}
    record['commands'].append(item)
    with (out / (label + '.stdout')).open('xb') as stdout, (out / (label + '.stderr')).open('xb') as stderr:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout,
            stderr=stderr, start_new_session=True, env=dict(os.environ,
                PYTHONDONTWRITEBYTECODE='1', GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0'))
        item.update(started=True, pid=proc.pid, pgid=proc.pid, parent_pid=os.getpid())
        publish()
        try:
            code = proc.wait(timeout=deadline)
        except subprocess.TimeoutExpired:
            item['timed_out'] = True
            os.killpg(proc.pid, signal.SIGKILL)
            code = proc.wait(timeout=3)
            item['owned_group_cleanup_attempted'] = True
        item.update(returncode=code, elapsed_seconds=time.monotonic()-start)
    for name in ('stdout', 'stderr'):
        raw = (out / (label + '.' + name)).read_bytes()
        item[name] = {'path': label + '.' + name, **pin(raw)}
    publish()
    print(json.dumps({k: item[k] for k in ('label', 'returncode', 'elapsed_seconds')}, sort_keys=True), flush=True)
    if code != 0 or item['timed_out']:
        raise RuntimeError('actual command failed: ' + label)


def clone(label, source, target, head):
    command(label+'-clone', ['git','clone','--no-hardlinks','--no-checkout','--single-branch',
        '--depth=1','file://'+str(source),str(target)], 120)
    command(label+'-origin', ['git','-C',str(target),'remote','set-url','origin',ORIGIN], 30)
    command(label+'-fetch', ['git','-C',str(target),'fetch','--no-tags','--depth=1',
        '--filter=blob:none','origin',head], 120)
    command(label+'-checkout', ['git','-C',str(target),'checkout','--detach',head], 120)


def identity(path):
    def git(*args):
        return subprocess.check_output(['git','--no-replace-objects','-C',str(path),*args],
            env=dict(os.environ,GIT_OPTIONAL_LOCKS='0',GIT_NO_LAZY_FETCH='1',GIT_TERMINAL_PROMPT='0'),timeout=30)
    assert not git('status','--porcelain=v1','--untracked-files=all')
    return {'commit':git('rev-parse','HEAD').decode().strip(),
            'tree':git('rev-parse','HEAD^{tree}').decode().strip()}


start = time.monotonic()
try:
    raw_args = Path('/proc/self/cmdline').read_bytes().split(b'\0')
    if b'-c' in raw_args:
        actual_source = raw_args[raw_args.index(b'-c')+1]
    else:
        actual_source = Path(__file__).read_bytes()
    (out / 'DRIVER_SOURCE.py').write_bytes(actual_source)
    record['driver_source'] = pin(actual_source)
    publish()
    prior = Path(record['prior_failed_run_retained'])
    prior_driver = (prior/'DRIVER_REPORT.json').read_bytes()
    prior_kernel = (prior/'packing/kernel.process.json').read_bytes()
    assert pin(prior_driver) == {'bytes':13995,'sha256':'be759bb3557a5421ee066419e7d1b928e915765ce0f64861ca1204d7ccbe5c93'}
    assert pin(prior_kernel) == {'bytes':573,'sha256':'7ffdd99d8bf9880d20d8bfe7f3182fb9fd9b4ff202ad3570c4a9661a8bfbc027'}
    assert json.loads(prior_driver)['status'] == 'FAIL'
    assert json.loads(prior_kernel)['timed_out'] is True
    record['prior_original_sixty_second_failure'] = {'driver':pin(prior_driver),'kernel_process':pin(prior_kernel),
        'retained_unchanged':True,'new_runtime_requires_new_actual_qualification':True}
    publish()
    clone('runtime', SEED, repo, RUNTIME)
    clone('author', repo, author, AUTHOR)
    assert identity(repo) == {'commit':RUNTIME,'tree':TREE}
    before_author = identity(author)
    assert before_author['commit'] == AUTHOR
    record['author_source'] = before_author
    for role in ('serial',):
        qualifier = author / 'hia/authoring/current_authority_g3/run_authority.py'
        qualifier_raw = qualifier.read_bytes()
        assert pin(qualifier_raw) == {'bytes': 16910, 'sha256': 'ceb5f1e9bc210f14029733fd45c08946f688b5761ee58c38731e13603940d2c5'}
        assert qualifier_raw == subprocess.check_output(['git','--no-replace-objects','-C',str(author),'show',AUTHOR+':hia/authoring/current_authority_g3/run_authority.py'], timeout=30)
        record['actual_captured_qualifier'] = {'path':str(qualifier), **pin(qualifier_raw)}
        bootstrap = ('import sys\np='+repr(str(qualifier))+'\nr='+repr(qualifier_raw)+'\nsys.argv=[p,*sys.argv[1:]]\ng={"__name__":"__main__","__file__":p,"__package__":None,"__spec__":None}\nexec(compile(r,p,"exec",dont_inherit=True),g)\n')
        (out/'CAPTURED_QUALIFIER.py').write_bytes(qualifier_raw)
        argv = [PYTHON,'-I','-B','-c',bootstrap,
            '--role',role,'--runtime',str(repo/'hia'),'--hepta',HEPTA,'--cold',CHAIN+'/cold.json',
            '--output',str(out/role),'--expected-runtime-commit',RUNTIME,'--expected-runtime-tree',TREE,
            '--expected-hepta-commit',record['hepta_commit'],'--expected-hepta-tree',record['hepta_tree'],
            '--producer-commit',AUTHOR,'--compiler-profile','native/public_hia_service_compiler_03b2_requalified_origin_v2.json',
            '--g3-baseline',CHAIN+'/modular-chain','--g3-generations',CHAIN+'/recursive-bool-generations']
        command('actual-'+role, argv, 4800)
        raw = (out/role/'QUALIFICATION.json').read_bytes()
        value = json.loads(raw)
        expected = {'serial':'ORIGINAL_SERIAL_BODIES_CURRENT_NATIVE_PASS',
                    'packing':'CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS'}[role]
        assert value['status'] == expected
        record[role] = {'path':role+'/QUALIFICATION.json',**pin(raw),'status':value['status']}
    assert identity(repo) == {'commit':RUNTIME,'tree':TREE} and identity(author) == before_author
    record.update(status='PASS', serial_replay_executed=True)
except BaseException:
    record['status'] = 'FAIL'
    record['error'] = traceback.format_exc()
    raise
finally:
    record['elapsed_seconds'] = time.monotonic()-start
    publish()
    print(json.dumps({'status':record['status'],'elapsed_seconds':record['elapsed_seconds']},sort_keys=True),flush=True)
