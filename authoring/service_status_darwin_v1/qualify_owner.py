#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual Darwin child/capture/HIA chain versus unchanged original helper.

This qualifies the standalone remote-helper boundary, not public SSH dispatch.
The private manager is an explicit subprocess fixture; real launchctl print
controls are separate and never start, stop, or reconfigure any real service.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import signal
import struct
import subprocess
import sys
import time
import traceback

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENC = lambda value: (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + '\n').encode()
MANAGER = r'''
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static void all(int fd,const void *raw,size_t n) {
 const char *p=raw;while(n){ssize_t k=write(fd,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)_exit(90);p+=k;n-=k;}
}
int main(int argc,char **argv){
 if(argc!=3||strcmp(argv[1],"print")||strncmp(argv[2],"system/",7))return 91;
 const char *name=argv[2]+7;
 if(!strcmp(name,"com.hepta.fixture.timeout")){
  const char *path=getenv("HEPTA_DARWIN_FIXTURE_MARKER");
  if(path){int fd=open(path,O_WRONLY|O_CREAT|O_APPEND,0600);if(fd<0)return 92;char b[128];int n=snprintf(b,sizeof(b),"%d %d\n",getpid(),getppid());all(fd,b,n);close(fd);}
  struct timespec t={120,0};while(nanosleep(&t,&t)&&errno==EINTR){}return 0;
 }
 if(!strcmp(name,"com.hepta.fixture.signal")){raise(SIGTERM);return 93;}
 if(!strcmp(name,"com.hepta.fixture.invalid")){const unsigned char x[]={0xff};all(1,x,1);return 0;}
 if(!strcmp(name,"com.hepta.fixture.failure")){all(1,"partial\r\n",9);all(2," query failed \r\n",16);return 17;}
 if(!strcmp(name,"com.hepta.fixture.unicode")){
  const unsigned char emoji[]={0xf0,0x9f,0x98,0x80};for(int i=0;i<65537;i++)all(1,emoji,4);all(1,"\r\n",2);
  for(int i=0;i<2047;i++)all(2," ",1);all(2,"\xe6\xb1\x89X",4);return 0;
 }
 if(!strcmp(name,"com.hepta.fixture.success")){
  all(1,"loaded \xf0\x9f\x90\xa7\r\n\xe6\xbc\xa2\r",17);
  all(2,"  diagnostic\r\n",14);return 0;
 }
 return 94;
}
'''


def wire(names):
    return b'SVCRQ001' + struct.pack('<Q', len(names)) + b''.join(
        struct.pack('<Q', len(name.encode())) + name.encode() for name in names)


def trace(path):
    raw = path.read_bytes()
    assert len(raw) % 48 == 0
    rows = []
    for at in range(0, len(raw), 48):
        assert raw[at:at + 8] == b'SVDTEV01'
        ns, event, pid, value, aux = struct.unpack_from('<5Q', raw, at + 8)
        rows.append(dict(ns=ns, event=event, pid=pid, value=value, aux=aux))
    assert rows and rows[0]['event'] == 1 and rows[-1]['event'] == 6
    assert all(a['ns'] <= b['ns'] for a, b in zip(rows, rows[1:]))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('build', 'original', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    build_raw = (args.build / 'BUILD.json').read_bytes()
    build = json.loads(build_raw)
    assert build['status'] == 'DARWIN_NATIVE_HELPER_BUILD_PASS'
    executable = Path(build['executable'])
    executable_raw = executable.read_bytes()
    assert SHA(executable_raw) == build['executable_sha256']
    original_raw = args.original.read_bytes()
    assert SHA(original_raw) == '39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
    report = dict(schema='hepta.runtime.darwin-owner-original-qualification.v1', status='RUNNING', cases=[],
        executable_sha256=SHA(executable_raw), original_sha256=SHA(original_raw), build_sha256=SHA(build_raw),
        private_manager_is_explicit_fixture=True, actual_apple_arm64=True, public_ssh_route_qualified=False,
        full_selfhost_darwin_qualified=False, whole_runtime_replaced=False)
    started = time.monotonic()
    environment = dict(os.environ)
    environment['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin'
    assert not any(k.startswith('DYLD_') for k in environment)
    bins = args.output / 'private-bin'
    bins.mkdir()
    source = args.output / 'manager.c'
    source.write_text(MANAGER)
    clang = build['clang']['path']
    assert SHA(Path(clang).read_bytes()) == build['clang']['sha256']
    cp = subprocess.run([clang, '-target', 'arm64-apple-macosx11.0.0', '-O2', '-Wall', '-Wextra', '-Werror',
        str(source), '-o', str(bins / 'launchctl')], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    (args.output / 'manager-compile.stdout').write_bytes(cp.stdout)
    (args.output / 'manager-compile.stderr').write_bytes(cp.stderr)
    assert cp.returncode == 0, cp.stderr
    fixture_environment = dict(environment, PATH=str(bins) + ':' + environment['PATH'])

    def compare(label, names, env, real=False):
        directory = args.output / label
        directory.mkdir()
        observations = {}
        for kind, argv, data in [('native', [str(executable)], wire(names)),
                ('original', [sys.executable, '-I', '-S', '-B', str(args.original)],
                    json.dumps({'platform': 'macos', 'services': names}).encode())]:
            begin = time.monotonic()
            with (directory / (kind + '.trace')).open('w+b', buffering=0) as receipt:
                if kind == 'native':
                    argv += ['--owner-trace-fd', str(receipt.fileno())]
                p = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    pass_fds=(receipt.fileno(),) if kind == 'native' else (), env=env, timeout=20)
            (directory / (kind + '.stdout')).write_bytes(p.stdout)
            (directory / (kind + '.stderr')).write_bytes(p.stderr)
            observations[kind] = dict(argv=argv, returncode=p.returncode, elapsed_seconds=time.monotonic() - begin,
                stdout_bytes=len(p.stdout), stdout_sha256=SHA(p.stdout), stderr_bytes=len(p.stderr))
            assert p.returncode == 0 and p.stderr == b'', (label, kind, observations[kind], p.stderr)
        actual = json.loads((directory / 'native.stdout').read_bytes())
        expected = json.loads((directory / 'original.stdout').read_bytes())
        assert actual == expected, (label, actual, expected)
        events = trace(directory / 'native.trace')
        spawn = [x for x in events if x['event'] == 3]
        waits = [x for x in events if x['event'] == 5]
        assert len(spawn) == len(waits) and {x['pid'] for x in spawn} == {x['pid'] for x in waits}
        assert events[-1]['value'] == 0 and all(x['value'] == x['pid'] for x in waits)
        if label == 'total-budget':
            assert len(spawn) == 5 and len([x for x in events if x['event'] == 4]) == 5
            assert len(actual['services']) == 6 and actual['services'][-1]['error'] == 'budget_exhausted'
        item = dict(case=label, passed=True, actual_system_launchctl=real, observations=observations,
            trace_sha256=SHA((directory / 'native.trace').read_bytes()), spawned=len(spawn), original_exact=True)
        report['cases'].append(item)
        print(json.dumps(item), flush=True)

    def cancellation(label, mode):
        directory = args.output / label
        directory.mkdir()
        marker = directory / 'child-pids'
        env = dict(fixture_environment, HEPTA_DARWIN_FIXTURE_MARKER=str(marker))
        with (directory / 'native.trace').open('w+b', buffering=0) as receipt:
            p = subprocess.Popen([str(executable), '--owner-trace-fd', str(receipt.fileno())],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(receipt.fileno(),), env=env)
            try:
                p.stdin.write(wire(['com.hepta.fixture.timeout']))
                p.stdin.close(); p.stdin = None
                until = time.monotonic() + 2
                while time.monotonic() < until:
                    assert p.poll() is None
                    if marker.exists() and len(marker.read_text().split()) == 2:
                        break
                    time.sleep(.01)
                child, parent = map(int, marker.read_text().split())
                assert parent == p.pid and p.poll() is None
                os.kill(child, 0)
                begin = time.monotonic()
                if mode == 'signal':
                    p.send_signal(signal.SIGTERM)
                else:
                    p.stdout.close(); p.stdout = None
                stdout, stderr = p.communicate(timeout=5)
                elapsed = time.monotonic() - begin
                assert p.returncode == 130 and not stdout and stderr == b'' and elapsed < 3.1
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError('owned child remains after cancellation')
            finally:
                if p.poll() is None:
                    p.kill(); p.wait(timeout=5)
        events = trace(directory / 'native.trace')
        assert events[0]['pid'] == events[-1]['pid'] == p.pid
        spawned = [x for x in events if x['event'] == 3 and x['pid'] == child]
        killed = [x for x in events if x['event'] == 4 and x['pid'] == child]
        waited = [x for x in events if x['event'] == 5 and x['pid'] == child]
        assert len(spawned) == len(killed) == len(waited) == 1
        assert killed[0]['value'] == killed[0]['aux'] == 0 and waited[0]['value'] == child
        assert waited[0]['aux'] & 127 == signal.SIGKILL
        assert spawned[0]['ns'] <= killed[0]['ns'] <= waited[0]['ns'] <= events[-1]['ns']
        assert events[-1]['value'] == 130
        item = dict(case=label, passed=True, helper_pid=p.pid, child_pid=child, elapsed_seconds=elapsed,
            actual_kill_and_original_wait=events, trace_sha256=SHA((directory / 'native.trace').read_bytes()))
        report['cases'].append(item)
        print(json.dumps(item), flush=True)

    try:
        missing = 'com.hepta.b622.definitely_missing'
        compare('real-missing-duplicates', [missing, missing], environment, True)
        compare('real-loaded', ['com.apple.logd'], environment, True)
        compare('capture-results-and-order', ['com.hepta.fixture.' + x for x in
            ['success', 'failure', 'signal', 'invalid', 'success']], fixture_environment)
        compare('unicode-character-boundaries', ['com.hepta.fixture.unicode'], fixture_environment)
        compare('64-ordered-aggregate-growth', ['com.hepta.fixture.success'] * 64, fixture_environment)
        compare('single-original-timeout', ['com.hepta.fixture.timeout'], fixture_environment)
        compare('total-budget', ['com.hepta.fixture.timeout'] * 6, fixture_environment)
        cancellation('signal-owned-drop', 'signal')
        cancellation('output-eof-owned-drop', 'output-eof')
        assert executable.read_bytes() == executable_raw and args.original.read_bytes() == original_raw
        assert (args.build / 'BUILD.json').read_bytes() == build_raw
        report.update(status='ACTUAL_DARWIN_HIA_HELPER_ORIGINAL_PASS', passed_cases=len(report['cases']))
    except BaseException:
        report.update(status='FAIL', failure=traceback.format_exc()); raise
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        report['fixture_manager'] = dict(source_sha256=SHA(source.read_bytes()),
            image_sha256=SHA((bins / 'launchctl').read_bytes()))
        (args.output / 'RESULT.json').write_bytes(ENC(report))
        print(json.dumps({k:v for k,v in report.items() if k != 'cases'}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
