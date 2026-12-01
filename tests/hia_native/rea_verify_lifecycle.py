#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe actual read-in-progress cancellation and post-close owner retirement.

SIGSTOP/CONT gates only the test process. All observations of its ordinary
public executable are read-only /proc reads. The real SDK monotonic five-second
EOF drain runs unchanged; no production selector, clock or owner state is set.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import signal
import struct
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from rea_evidence_verify_cases import base_record


def require(value, message):
    if not value:
        raise AssertionError(message)


class Observer:
    def __init__(self, process):
        self.process, self.pid = process, process.pid
        self.mem = os.open('/proc/' + str(self.pid) + '/mem', os.O_RDONLY | os.O_CLOEXEC)
        found = []
        for line in Path('/proc/' + str(self.pid) + '/maps').read_text().splitlines():
            fields = line.split()
            start, end = map(lambda s: int(s, 16), fields[0].split('-'))
            if fields[1][:2] != 'rw' or end - start < 16384:
                continue
            raw = os.pread(self.mem, 64, start)
            if raw[40:48] == b'HRGENG02' and struct.unpack_from('<Q', raw, 8)[0] == start + 8192:
                found.append(start)
        require(len(found) == 1, ('one actual engine', found))
        self.engine = found[0]
        require(self.word(self.engine + 15168) == 1, 'actual pump cooperative owner enabled')
        self.pump = self.word(self.engine + 472) - 1216
        require(self.word(self.pump + 240) == self.engine, 'actual stack pump engine identity')
        self.stopped = False

    def word(self, at):
        return struct.unpack('<Q', os.pread(self.mem, 8, at))[0]

    def stop(self):
        require(not self.stopped, 'test process already stopped')
        os.kill(self.pid, signal.SIGSTOP)
        pid, status = os.waitpid(self.pid, os.WUNTRACED)
        require(pid == self.pid and os.WIFSTOPPED(status), 'actual stop was not observed')
        self.stopped = True

    def resume(self):
        require(self.stopped, 'test process was not stopped')
        os.kill(self.pid, signal.SIGCONT)
        self.stopped = False

    def file_descriptor(self, path):
        for fd in Path('/proc/' + str(self.pid) + '/fd').iterdir():
            try:
                if os.readlink(fd) != str(path):
                    continue
                rows = dict(line.split(':', 1) for line in Path('/proc/' + str(self.pid) + '/fdinfo/' + fd.name).read_text().splitlines())
                return dict(fd=int(fd.name), position=int(rows['pos'].strip()), target=os.readlink(fd))
            except FileNotFoundError:
                continue
        return None

    def freeze_read(self, path, require_drain=False):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            fd = self.file_descriptor(path)
            if fd and 0 < fd['position'] < path.stat().st_size // 2:
                if require_drain and self.word(self.pump + 328) != 1:
                    time.sleep(0.0001)
                    continue
                self.stop()
                fd = self.file_descriptor(path)
                phase = self.word(self.pump + 328)
                if fd and 0 < fd['position'] < path.stat().st_size // 2 and (not require_drain or phase == 1):
                    nodes = []
                    node = self.word(self.pump + 296)
                    while node:
                        require(len(nodes) < 64, 'test task list escaped')
                        if self.word(node + 3888) == 1:
                            nodes.append(node)
                        node = self.word(node + 8)
                    require(len(nodes) == 1, ('one actual pending REA task', nodes))
                    node = nodes[0]
                    side = self.word(node + 3896)
                    require(side and os.pread(self.mem, 8, side) == b'HRVNODE1', 'actual task side allocation')
                    detached = self.word(side + 24)
                    descriptor = side + 128 if detached else self.engine + 8192 + 108 * 64
                    context = self.word(descriptor + 8)
                    require(context and os.pread(self.mem, 8, context) == b'HRRVEC01', 'actual emitted REA context')
                    require(self.word(context + 40) == 0 and self.word(context + 304) == 1,
                            'actual file operation is incomplete')
                    actor = self.word(context + 192)
                    return dict(pid=self.pid, fd=fd, pump_phase=phase,
                                actual_drain_start_ns=self.word(self.pump + 880), node=node, side=side,
                                detached=bool(detached), owner=context, actor_read_bytes=self.word(actor + 112),
                                actual_file_descriptor_context=self.word(context + 208),
                                owner_steps=self.word(context + 112),
                                owner_frame_hex=os.pread(self.mem, 320, context).hex(),
                                task_side_hex=os.pread(self.mem, 320, side).hex())
                self.resume()
            time.sleep(0.0001)
        raise AssertionError('real read-in-progress witness was not obtained')

    def close(self):
        if self.stopped:
            self.resume()
        os.close(self.mem)


class HeldReadWorker:
    """Pause one real outstanding read borrower through a stable pidfd.

    This portable control makes no claim about the exact kernel instruction.
    The descriptor in-flight bit and unacknowledged action are captured;
    individual kernel instructions are not claimed. The main process runs.
    """
    def __init__(self, observer):
        self.observer, self.pidfd, self.held = observer, None, None

    def hold(self, path):
        observer = self.observer
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                worker = observer.word(observer.engine + 15184)
                if not worker:
                    continue
                raw = os.pread(observer.mem, 112, worker)
                words = struct.unpack('<14Q', raw)
                owner, descriptor, pid, state = words[2], words[3], words[8], words[9]
                if state != 1 or not pid or not descriptor:
                    continue
                file_work = observer.word(descriptor + 16)
                action = os.pread(observer.mem, 96, file_work + 256)
                values = struct.unpack('<12Q', action)
                if values[2] != 7 or values[8] != 0:
                    continue
                fd = observer.word(descriptor + 80)
                if os.readlink('/proc/' + str(observer.pid) + '/fd/' + str(fd)) != str(path):
                    continue
                handle = os.pidfd_open(pid, 0)
                self.pidfd = handle
                signal.pidfd_send_signal(handle, signal.SIGSTOP)
                until = time.monotonic() + 2
                stopped = False
                while time.monotonic() < until:
                    status = Path('/proc/' + str(pid) + '/status').read_text()
                    stopped = any(line.startswith('State:\tT') for line in status.splitlines())
                    if stopped or 'State:\tZ' in status:
                        break
                    time.sleep(0.0001)
                if stopped and observer.word(worker + 64) == pid and observer.word(worker + 72) == 1:
                    require(observer.word(owner + 312) == 1 and observer.word(owner + 320) == worker,
                            'actual incomplete IO borrower identity')
                    require(observer.word(file_work + 320) == 0, 'stopped borrower has no actual ACK')
                    self.held = dict(pid=pid, worker=worker, owner=owner, descriptor=descriptor,
                                     actual_fd=fd, file_work=file_work, action_hex=action.hex(),
                                     worker_frame_hex=os.pread(observer.mem, 112, worker).hex(),
                                     owner_frame_hex=os.pread(observer.mem, 336, owner).hex(),
                                     descriptor_inflight=observer.word(descriptor + 40),
                                     actual_syscall_entry_observed=False, actual_read_borrow_incomplete=True,
                                     kernel_result_modified=False, stable_pidfd_signal=True)
                    return self.held
                self.release()
            except (FileNotFoundError, ProcessLookupError, OSError) as error:
                self.release()
                if isinstance(error, PermissionError):
                    raise
            time.sleep(0.00001)
        raise AssertionError('real outstanding read worker was not captured')

    def release(self):
        if self.pidfd is not None:
            try:
                signal.pidfd_send_signal(self.pidfd, signal.SIGCONT)
            except ProcessLookupError:
                pass
            finally:
                os.close(self.pidfd)
                self.pidfd = None

    close = release


def qualify_blocking_workers(module, elf, output, payload):
    records = []
    for kind in ('blocked-worker-notification', 'blocked-worker-eof', 'same-descriptor-mutation'):
        folder = output / kind
        folder.mkdir()
        evidence = folder / 'evidence.json'
        evidence.write_bytes(payload)
        host = dict(ssh_target='unused-rea-worker', platform='linux', remote_state_dir='/remote',
                    execution_mode='isolated', allow_execute=False, allow_write=False,
                    allowed_read_path_prefixes=[], allowed_write_path_prefixes=[])
        config = folder / 'config.json'
        config.write_text(json.dumps(dict(state_dir=str(folder / 'state'),
                                          controller_workspace_roots=[str(folder)], hosts={'fixture': host})))
        session = module.Session(elf, config, folder / 'session', {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        observer = Observer(session.process)
        gate = HeldReadWorker(observer)
        before = {name: sorted(os.listdir('/proc/' + str(session.process.pid) + '/' + name)) for name in ('fd', 'task')}
        try:
            session.send({'jsonrpc': '2.0', 'id': 20, 'method': 'tools/call',
                          'params': {'name': 'rea_verify_evidence', 'arguments': {'path': str(evidence)}}})
            held = gate.hold(evidence)
            (folder / 'actual-read-worker.json').write_text(json.dumps(held, indent=2) + '\n')
            if kind == 'blocked-worker-eof':
                session.process.stdin.close()
                until = time.monotonic() + 8
                while time.monotonic() < until and observer.word(observer.pump + 328) != 4:
                    time.sleep(0.001)
                require(observer.word(observer.pump + 328) == 4, 'real SDK transport close and handler Drop')
                require(observer.word(observer.pump + 296) == 0, 'dropped handler task was not retired')
                require(observer.word(observer.engine + 15184) == held['worker']
                        and observer.word(observer.engine + 15192) == 1, 'actual abandoned worker custody')
                require(observer.word(held['worker'] + 96) == 1 and observer.word(held['worker'] + 16) == held['owner'],
                        'actual borrower retained after future destruction')
                require(observer.word(held['owner'] + 208) == held['descriptor']
                        and observer.file_descriptor(evidence) is not None, 'live IO was closed before its borrower retired')
                require(session.process.poll() is None, 'runtime failed to await its blocking worker')
                drain = observer.word(observer.pump + 880)
                require(time.monotonic_ns() >= drain + 5_000_000_000, 'original five-second drain did not expire')
                observed = dict(actual_drain_start_ns=drain, post_close_phase=4,
                                task_count=0, real_worker_orphans=1, owned_descriptor_retained=True,
                                worker_frame_hex=os.pread(observer.mem, 112, held['worker']).hex())
                gate.release()
                observer.close()
                observer = None
                code = session.finish()
                require(not Path('/proc/' + str(held['pid'])).exists(), 'actual abandoned worker was not reaped')
                records.append(dict(kind=kind, passed=True, held=held, after_future_drop=observed,
                                    actual_worker_reaped=True, actual_owner_destroyed=True, exit_code=code))
            else:
                if kind == 'blocked-worker-notification':
                    session.send({'jsonrpc': '2.0', 'method': 'notifications/cancelled',
                                  'params': {'requestId': 20, 'reason': 'actual outstanding IO worker'}})
                else:
                    before_stat = evidence.stat()
                    with evidence.open('r+b') as stream:
                        stream.seek(-1, os.SEEK_END)
                        stream.write(b'\t')
                        stream.flush()
                        os.fsync(stream.fileno())
                    require(evidence.stat().st_ino == before_stat.st_ino
                            and evidence.stat().st_size == before_stat.st_size
                            and evidence.stat().st_mtime_ns != before_stat.st_mtime_ns,
                            'same admitted inode changed its actual metadata')
                session.send({'jsonrpc': '2.0', 'id': 21, 'method': 'ping'})
                ping = session.receive()
                require(ping.get('id') == 21 and ping.get('result') == {}, 'main pump blocked behind actual IO worker')
                require(observer.word(held['worker'] + 72) == 1
                        and observer.word(held['file_work'] + 320) == 0, 'ping requires no fabricated IO completion')
                gate.release()
                if kind == 'same-descriptor-mutation':
                    reply = session.receive()
                    wanted = {'content': [{'type': 'text', 'text': 'REA inspection denied: admitted artifact changed during read'}], 'isError': True}
                    require(reply.get('id') == 20 and reply.get('result') == wanted, ('actual metadata race rejection', reply))
                until = time.monotonic() + 30
                while observer.word(observer.pump + 296) and time.monotonic() < until:
                    time.sleep(0.001)
                require(observer.word(observer.pump + 296) == 0, 'completed IO handler did not retire')
                require(observer.word(observer.engine + 15184) == 0
                        and observer.word(observer.engine + 15192) == 0
                        and observer.word(observer.engine + 15176) == 0, 'worker/stack/wake storage did not retire')
                require(observer.file_descriptor(evidence) is None, 'actual admitted descriptor leaked')
                require(not Path('/proc/' + str(held['pid'])).exists(), 'actual read worker was not reaped')
                after = {name: sorted(os.listdir('/proc/' + str(session.process.pid) + '/' + name)) for name in ('fd', 'task')}
                require(after == before and session.buffer == b'', ('actual resource retirement', before, after))
                observer.close()
                observer = None
                code = session.finish()
                records.append(dict(kind=kind, passed=True, held=held, ping=ping,
                                    original_notification_retains_future=kind == 'blocked-worker-notification',
                                    actual_same_inode_mutation_rejected=kind == 'same-descriptor-mutation',
                                    descriptors_and_worker_storage_retired=True, actual_worker_reaped=True,
                                    resources_before=before, resources_after=after, exit_code=code))
            expected = payload[:-1] + b'\t' if kind == 'same-descriptor-mutation' else payload
            require(evidence.read_bytes() == expected, 'native read altered the fixture')
            print(json.dumps({'case': kind, 'status': 'PASS'}), flush=True)
        finally:
            gate.close()
            if observer is not None:
                observer.close()
            session.close()
    return records


def qualify_cpu_poll(module, elf, output, payload):
    """Observe the synchronous parse after all file IO, without adding a yield."""
    folder = output / 'cpu-phase-retains-poll'
    folder.mkdir()
    evidence = folder / 'evidence.json'
    evidence.write_bytes(payload)
    host = dict(ssh_target='unused-rea-cpu', platform='linux', remote_state_dir='/remote',
                execution_mode='isolated', allow_execute=False, allow_write=False,
                allowed_read_path_prefixes=[], allowed_write_path_prefixes=[])
    config = folder / 'config.json'
    config.write_text(json.dumps(dict(state_dir=str(folder / 'state'),
                                      controller_workspace_roots=[str(folder)], hosts={'fixture': host})))
    session = module.Session(elf, config, folder / 'session', {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    observer = Observer(session.process)
    try:
        session.send({'jsonrpc': '2.0', 'id': 20, 'method': 'tools/call',
                      'params': {'name': 'rea_verify_evidence', 'arguments': {'path': str(evidence)}}})
        observed, deadline = None, time.monotonic() + 15
        while time.monotonic() < deadline:
            worker = observer.word(observer.engine + 15184)
            if not worker:
                continue
            try:
                owner = observer.word(worker + 16)
                if not owner or observer.word(owner + 304) or observer.word(owner + 312):
                    continue
                if observer.word(owner + 72) not in (3, 4, 5, 6, 12, 13):
                    continue
                observer.stop()
                if (observer.word(owner + 304) or observer.word(owner + 312)
                        or observer.word(owner + 40) or observer.word(owner + 208)):
                    observer.resume()
                    continue
                require(observer.word(worker + 64) == 0, 'previous IO worker was actually reaped')
                require(observer.word(owner + 184) == len(payload), 'complete actual file capture precedes CPU parse')
                observed = dict(owner=owner, worker=worker, callee=observer.word(owner + 72),
                                complete_capture=observer.word(owner + 184), owner_steps=observer.word(owner + 112),
                                descriptor_owner=0, pending_descriptor=0, pending_file=0, actual_worker_pid=0,
                                owner_frame_hex=os.pread(observer.mem, 336, owner).hex())
                break
            except OSError:
                if observer.stopped:
                    observer.resume()
        require(observed is not None, 'actual post-IO synchronous CPU witness')
        (folder / 'actual-cpu-phase.json').write_text(json.dumps(observed, indent=2) + '\n')
        session.send({'jsonrpc': '2.0', 'method': 'notifications/cancelled',
                      'params': {'requestId': 20, 'reason': 'arrived during synchronous verification'}})
        session.send({'jsonrpc': '2.0', 'id': 21, 'method': 'ping'})
        observer.resume()
        first, second = session.receive(), session.receive()
        require(first.get('id') == 20 and first.get('result', {}).get('isError') is False,
                ('synchronous computation completes before queued cancellation is received', first))
        require(second.get('id') == 21 and second.get('result') == {}, 'ping follows the actual uninterrupted handler poll')
        observer.close()
        observer = None
        code = session.finish()
        require(evidence.read_bytes() == payload, 'synchronous verification changed file bytes')
        print(json.dumps({'case': 'cpu-phase-retains-poll', 'status': 'PASS'}), flush=True)
        return dict(kind='cpu-phase-retains-poll', passed=True, actual_cpu=observed,
                    response_order=[20, 21], queued_notification_did_not_interrupt_cpu=True,
                    complete_file_before_parse=True, exit_code=code)
    finally:
        if observer is not None:
            observer.close()
        session.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elf', type=Path, required=True)
    parser.add_argument('--elf-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(hashlib.sha256(args.elf.read_bytes()).hexdigest() == args.elf_sha256, 'complete executable identity')
    spec = importlib.util.spec_from_file_location('rea_lifecycle_original_session', ROOT / 'tests/hia_native/combined259_retained_routes/run.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    base = json.dumps(base_record(), separators=(',', ':')).encode()
    payload = base + b' ' * ((8 << 20) - len(base))
    cases = []
    started = time.monotonic()
    report = dict(schema='hepta.runtime.public-rea-verify.actual-lifecycle.v1', status='RUNNING',
                  elf_sha256=args.elf_sha256, actual_default_entrypoint=True, private_input_selectors=False,
                  read_only_proc_observation=True, external_stop_fixture=True, clock_or_budget_modified=False,
                  complete_fresh_build_qualified=False, whole_runtime_replaced=False)
    try:
        for kind in ('notification', 'eof'):
            folder = out / kind
            folder.mkdir()
            evidence = folder / 'evidence.json'
            evidence.write_bytes(payload)
            host = dict(ssh_target='unused-rea-lifecycle', platform='linux', remote_state_dir='/remote',
                        execution_mode='isolated', allow_execute=False, allow_write=False,
                        allowed_read_path_prefixes=[], allowed_write_path_prefixes=[])
            config = folder / 'config.json'
            config.write_text(json.dumps(dict(state_dir=str(folder / 'state'), controller_workspace_roots=[str(folder)], hosts={'fixture': host})))
            session = module.Session(args.elf.resolve(), config, folder / 'session', {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
            observer = Observer(session.process)
            before = {k: sorted(os.listdir('/proc/' + str(session.process.pid) + '/' + k)) for k in ('fd', 'task')}
            try:
                session.send({'jsonrpc': '2.0', 'id': 20, 'method': 'tools/call',
                              'params': {'name': 'rea_verify_evidence', 'arguments': {'path': str(evidence)}}})
                first = observer.freeze_read(evidence)
                (folder / 'read-in-progress.json').write_text(json.dumps(first, indent=2) + '\n')
                if kind == 'notification':
                    session.send({'jsonrpc': '2.0', 'method': 'notifications/cancelled', 'params': {'requestId': 20, 'reason': 'actual read lifecycle'}})
                    session.send({'jsonrpc': '2.0', 'id': 21, 'method': 'ping'})
                    observer.resume()
                    reply = session.receive()
                    require(reply.get('id') == 21 and reply.get('result') == {}, ('other request remains live', reply))
                    until = time.monotonic() + 20
                    while observer.word(observer.pump + 296) and time.monotonic() < until:
                        time.sleep(0.001)
                    require(observer.word(observer.pump + 296) == 0, 'cancelled token task did not retire after real completion')
                    require(observer.file_descriptor(evidence) is None, 'completed read leaked its file descriptor')
                    after = {k: sorted(os.listdir('/proc/' + str(session.process.pid) + '/' + k)) for k in ('fd', 'task')}
                    require(before == after, ('completed request resources', before, after))
                    require(session.buffer == b'', 'cancelled response escaped original registry')
                    observer.close()
                    observer = None
                    code = session.finish()
                    cases.append(dict(kind=kind, passed=True, observed_read=first, ping=reply,
                                      original_notification_retains_future=True, cancelled_response_discarded=True,
                                      actual_descriptor_retired=True, resources_before=before, resources_after=after, exit_code=code))
                else:
                    session.process.stdin.close()
                    observer.resume()
                    drain = observer.freeze_read(evidence, require_drain=True)
                    (folder / 'actual-eof-drain.json').write_text(json.dumps(drain, indent=2) + '\n')
                    deadline = drain['actual_drain_start_ns'] + 5_000_000_000
                    remaining = (deadline - time.monotonic_ns()) / 1e9
                    if remaining > 0:
                        time.sleep(remaining + 0.03)
                    require(time.monotonic_ns() >= deadline, 'real unchanged five-second drain not expired')
                    observer.resume()
                    observer.close()
                    observer = None
                    code = session.finish()
                    require(not Path('/proc/' + str(first['pid'])).exists(), 'actual process remains live after EOF')
                    cases.append(dict(kind=kind, passed=True, observed_read=first, actual_drain=drain,
                                      actual_monotonic_deadline_ns=deadline, result_emitted=False,
                                      actual_post_close_future_destroyed=True, actual_descriptor_retired=True, exit_code=code))
                require(evidence.read_bytes() == payload, 'read-only verifier changed the file')
            finally:
                if observer is not None:
                    observer.close()
                session.close()
            print(json.dumps({'case': kind, 'status': 'PASS'}), flush=True)
        cases.extend(qualify_blocking_workers(module, args.elf.resolve(), out, payload))
        cases.append(qualify_cpu_poll(module, args.elf.resolve(), out, payload))
        report.update(status='PASS', cases=cases, actual_blocking_workers=True,
                      cpu_parser_verifier_not_cooperatively_yielded=True,
                      worker_read_entry_trace_qualified=False)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), cases=cases)
        raise
    finally:
        report['seconds'] = time.monotonic() - started
        (out / 'result.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    main()
