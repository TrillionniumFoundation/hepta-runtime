#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original Core and real 180-image capabilities in controlled await windows.

The retained native and Rust executables are unchanged. Owned-child clone
stops hold real blocking workers; an actual Unix agent holds actual replies.
Private scheduler observations remain an explicit component precondition.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
from types import ModuleType

BASE = 'c235919bcafbadf5cc2779b03cb16bd85e8b5538961ae3a21722dc5c16c79572'
CLONE = 'f9c380003f64d690c1029eaad99957b763e94681c252e81be1bbfde596397639'
AGENT = 'ec2667035fab8bd79dfc3ce86302d4e3ece6a84a6229627a5eab552635857efc'
SHA = lambda b: hashlib.sha256(b).hexdigest()


def main():
    parser = argparse.ArgumentParser(add_help=False)
    for name in ('base-gate', 'clone-observer', 'agent-observer'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--lifecycle-proof-sha256', required=True)
    args, remaining = parser.parse_known_args()
    raw = args.base_gate.read_bytes()
    assert SHA(raw) == BASE
    changes = [
        ("hepta.runtime.pool-core-complete-verification-behavior.recovery.v1", "hepta.runtime.pool-core-real-lifecycle-controls.recovery.v1"),
        ("typed_lookup_scenarios='new ordinary 8s total requests with actual peer blocking 3s; unchanged original agent min(deadline,now+2s) cap'",
         "typed_lookup_scenarios='not rerun here; known 500ms failure has retained complete durable logs; historical JSON custody remains missing'"),
        ("scheduler_scope='explicit private poll_budget/start_branch capability; this gate supplies eligible/agent-first observations'",
         "scheduler_scope='explicit private budget/start observations; native denied-budget and both start branches are tested; no full Tokio RNG or budget integration claim'"),
    ]
    text = raw.decode()
    for before, after in changes:
        assert text.count(before) == 1
        text = text.replace(before, after)
    restored = text
    for before, after in reversed(changes):
        assert restored.count(after) == 1
        restored = restored.replace(after, before)
    assert restored.encode() == raw
    module = ModuleType('core_real_lifecycle_base')
    module.__file__ = str(args.base_gate)
    exec(compile(text, str(args.base_gate), 'exec', dont_inherit=True), module.__dict__)
    original_factory = module.gate_class

    def factory(peer, root, agent):
        Base = original_factory(peer, root, agent)

        class Gate(Base):
            def __init__(self, *values):
                super().__init__(*values)
                lifecycle_source=self.guard.capture(Path(__file__))
                lifecycle_old=self.guard.capture(Path(__file__).with_name('LIFECYCLE_ORIGINAL.py'))
                assert SHA(lifecycle_old)=='69651a482148060ce802594fb0fed05f42152b1eb6d9aa331f3d100d9102d4c9'
                lifecycle_proof=self.guard.capture(Path(__file__).with_name('LIFECYCLE_PROJECTION.json'))
                assert SHA(lifecycle_proof)==args.lifecycle_proof_sha256
                lp=json.loads(lifecycle_proof)
                assert self.support.pin(lifecycle_source)==lp['executed']
                restored_lifecycle=lifecycle_source.decode()
                for edit in reversed(lp['edits']):
                    assert restored_lifecycle.count(edit['after'])==1
                    restored_lifecycle=restored_lifecycle.replace(edit['after'],edit['before'])
                assert restored_lifecycle.encode()==lifecycle_old
                assert self.guard.capture(args.base_gate) == raw
                self.observers = {}
                for name, path, digest in (('clone', args.clone_observer, CLONE), ('agent', args.agent_observer, AGENT)):
                    content = self.guard.capture(path)
                    assert SHA(content) == digest
                    self.observers[name] = self.support.module('core_real_' + name + '_observer', path, content)
                projected = self.a.output / 'base_projection.py'
                projected.write_text(text)
                self.guard.capture(projected)
                self.support.write(self.a.output / 'SOURCE_PROJECTION.json', dict(
                    complete_base=BASE, complete_inverse_exact=True, changes=changes,
                    runtime_executables_unchanged=True,
                    clone_barrier='exact owned Popen child and its actual clone event workers; no text/data/register/syscall-result edits',
                    agent_barrier='new test-only real Unix transport; original 76-scenario AgentServer remains unchanged',
                    no_qualification_of_global_query_coordination_or_full_scheduler=True))
                self.guard.capture(self.a.output / 'SOURCE_PROJECTION.json')

            def case(self, name, body):
                before = agent.AgentServer
                agent.AgentServer = self.observers['agent'].AgentServer
                try:
                    return super().case(name, body)
                finally:
                    agent.AgentServer = before

            def native_snapshot(self, pair):
                code, raw, header = pair.ctl(6)
                assert code == 0 and len(raw) == 40
                active, stopped, budget, starts, wake = struct.unpack('<5Q', raw)
                value = dict(active=active, stopped=bool(stopped), budget=budget, starts=starts, wake=wake)
                assert stopped in (0, 1)
                pair.evidence('native-scheduler-snapshot', None, value)
                return value

            def wait_drained(self, pair, stopped):
                end = time.monotonic() + 2
                seen = {}
                while True:
                    left = pair.command(dict(operation='snapshot'))
                    right = self.native_snapshot(pair)
                    seen = dict(original=left, native=right)
                    if left['active'] == right['active'] == 0:
                        assert left['stopped'] is stopped and right['stopped'] is stopped, seen
                        break
                    assert time.monotonic() < end, ('original two-second drain control', seen)
                    time.sleep(0.002)
                pair.evidence('actual-worker-retired', seen['original'], seen['native'])
                pair.snapshot((0, stopped))

            def worker(self, pair, inputs, server, mode, count=1, kind=1):
                # Stop the first actual blocking workers before they execute.
                # These controls retire during the first validation round, so
                # they do not initialize or consume the later agent identity.
                observers = []
                try:
                    for process in (pair.original.process, pair.native.process):
                        observers.append(self.observers['clone'].CloneBarrier(process, count,
                            file_open=inputs['profile'] if mode == 'independent' else None).start())
                    held = []
                    for number in range(count):
                        deadline = time.monotonic_ns() + (700_000_000 if mode == 'deadline' else 4_000_000_000)
                        slot = pair.start(kind, deadline)
                        left = pair.command(dict(operation='poll', request=slot))
                        code, raw, _ = pair.ctl(2, slot)
                        assert left == dict(ready=False) and code == module.WAIT and not raw
                        for observer in observers:
                            observer.wait_held(number + 1)
                        held.append(slot)
                    pair.snapshot((count, False))
                    if mode == 'independent':
                        pair.run(1)
                        pair.snapshot((count, False))
                    if mode == 'cancel':
                        pair.cancel()
                        for slot in held:
                            pair.finish(slot, False)
                        pair.snapshot((count, True))
                    elif mode == 'deadline':
                        while time.monotonic_ns() <= deadline:
                            time.sleep(0.002)
                        for slot in held:
                            pair.finish(slot, False)
                        pair.snapshot((count, True))
                    else:
                        if mode == 'late-error':
                            inputs['known'].write_bytes(inputs['known'].read_bytes() + b'\n')
                        for slot in held:
                            pair.free(slot)
                        pair.snapshot((count, False))
                    code, raw, _ = pair.ctl(8)
                    assert code == 0xfffffff9 and not raw, 'Core freed while real worker still retained'
                    pair.evidence('retained-Core-free-refused', None, dict(return_value=code))
                    for observer in observers:
                        observer.unblock()
                    self.wait_drained(pair, True)
                finally:
                    failures = []
                    for number, observer in enumerate(observers):
                        try:
                            row = observer.finish()
                        except BaseException as error:
                            failures.append(error)
                            row = dict(pid=observer.pid, events=observer.rows, errors=observer.errors,
                                       selected_worker_tids=sorted(observer.selected), failed=True)
                        path = inputs['case'] / ('actual-clones-' + str(number) + '.json')
                        self.support.write(path, row)
                        self.guard.capture(path)
                    if failures:
                        raise BaseExceptionGroup('all owned clone observers retired', failures)

            def until_agents(self, pair, server, slot):
                pids = [pair.original.process.pid, pair.native.process.pid]
                end = time.monotonic() + 2
                while not server.blocked(pids):
                    left = pair.command(dict(operation='poll', request=slot))
                    code, raw, _ = pair.ctl(2, slot)
                    assert left == dict(ready=False) and code == module.WAIT and not raw, (left, code, raw)
                    assert time.monotonic() < end, 'both actual agent requests did not reach held replies'
                    time.sleep(0.002)
                pair.evidence('both-original-file-rounds-accepted-before-agent', dict(pid=pids[0]), dict(pid=pids[1]),
                              dict(actual_peer_rows=list(server.rows)))
                pair.snapshot((0, False))
                return pids

            def agent_case(self, pair, inputs, server, kind, mode):
                if mode != 'late-bind':
                    pair.run(0, stop=False)
                server.arm()
                slot = pair.start(kind)
                self.until_agents(pair, server, slot)
                if mode == 'drop':
                    pair.free(slot)
                    pair.snapshot((0, False))
                    server.release_all()
                    pair.run(kind, stop=False)
                elif mode == 'cancel':
                    pair.cancel()
                    pair.finish(slot, False, stop=True)
                    server.release_all()
                elif mode == 'second-read':
                    inputs['known'].write_bytes(inputs['known'].read_bytes() + b'\n')
                    server.release_all()
                    pair.finish(slot, False, stop=True)
                else:
                    assert mode == 'late-bind'
                    # Both earlier checks started with an empty OnceLock and
                    # reached real agent I/O. A separate real initialize now
                    # publishes identity before those first replies complete.
                    pair.run(0, stop=False)
                    server.release_all()
                    pair.finish(slot, stop=False)

            def budget(self, pair, inputs, server, kind):
                pair.run(0, stop=False)
                before = self.native_snapshot(pair)
                slot = pair.start(kind)
                code, raw, _ = pair.ctl(9, kind=0, low=1)
                assert code == 0 and not raw
                for _ in range(2):
                    code, raw, _ = pair.ctl(2, slot)
                    assert code == module.WAIT and not raw
                after = self.native_snapshot(pair)
                assert after['budget'] == before['budget'] + 2 and after['starts'] == before['starts']
                assert after['stopped'] is False
                code, raw, _ = pair.ctl(9, kind=1, low=1)
                assert code == 0 and not raw
                pair.finish(slot, stop=False)
                pair.evidence('private-budget-Pending-before-biased-select', None, dict(before=before, after=after))

            def both_ready(self, pair, inputs, server, kind, branch):
                pair.run(0, stop=False)
                server.arm()
                slot = pair.start(kind)
                pids = self.until_agents(pair, server, slot)
                before = self.native_snapshot(pair)
                code, raw, _ = pair.ctl(9, kind=0, low=branch)
                assert code == 0 and not raw
                pair.cancel()
                server.release_all()
                until = time.monotonic() + 2
                while not server.sent_to(pids):
                    assert time.monotonic() < until
                    time.sleep(0.001)
                for _ in range(2):
                    code, raw, _ = pair.ctl(2, slot)
                    assert code == module.WAIT and not raw
                after = self.native_snapshot(pair)
                assert after['budget'] == before['budget'] + 2 and after['starts'] == before['starts']
                assert after['stopped'] is True
                code, raw, _ = pair.ctl(9, kind=1, low=branch)
                assert code == 0 and not raw
                done = {}
                until = time.monotonic() + 2
                while len(done) != 2:
                    assert time.monotonic() < until
                    if 'original' not in done:
                        row = pair.command(dict(operation='poll', request=slot))
                        if row['ready']:
                            done['original'] = row['result']
                    if 'native' not in done:
                        code, raw, _ = pair.ctl(2, slot)
                        if code != module.WAIT:
                            done['native'], frame = module.result(code, raw, kind)
                            again, borrowed, _ = pair.ctl(3, slot)
                            assert (again, borrowed) == (code, raw)
                    if len(done) != 2:
                        time.sleep(0.001)
                errors = ('observation validation cancelled or expired before authority acceptance',
                          'observation profile check stopped')
                expected = [dict(ok=False, typed_deadline=False, error=message) for message in errors]
                left = module.canonical(done['original'], pair.created['original']['path'])
                right = module.canonical(done['native'], pair.created['native']['path'])
                # Original Tokio's random start is not fixed by this transport.
                # Check its complete simultaneous-ready result domain; separately
                # require the native chosen branch's exact original result.
                assert left in expected and right == expected[branch], (left, right, branch)
                pair.evidence('both-ready-original-domain-and-exact-native-branch', done['original'], done['native'],
                              dict(original_allowed=expected, private_native_start=branch,
                                   exact_cross_domain_choice_claimed=False, native_frame=frame,
                                   budget_before=before, budget_pending=after))
                pair.free(slot)
                pair.snapshot((0, True))

            def run(self):
                for mode in ('drop', 'late-error', 'cancel', 'deadline'):
                    for kind in (1, 2, 3):
                        self.case('retained-worker-' + mode + '-' + str(kind),
                                  lambda p, v, s, m=mode, k=kind: self.worker(p, v, s, m, kind=k))
                self.case('eight-retained-callers-plus-independent-validation',
                          lambda p, v, s: self.worker(p, v, s, 'independent', 8))
                for mode in ('drop', 'cancel', 'second-read', 'late-bind'):
                    for kind in (2, 3):
                        self.case('agent-' + mode + '-' + str(kind),
                                  lambda p, v, s, m=mode, k=kind: self.agent_case(p, v, s, k, m))
                for kind in (1, 2):
                    self.case('private-budget-' + str(kind), lambda p, v, s, k=kind: self.budget(p, v, s, k))
                for kind in (2, 3):
                    for branch in (0, 1):
                        self.case('both-ready-' + str(kind) + '-' + str(branch),
                                  lambda p, v, s, k=kind, b=branch: self.both_ready(p, v, s, k, b))
                assert len(self.cases) == 27
                self.recheck()

        return Gate

    module.gate_class = factory
    sys.argv = [str(Path(__file__)), *remaining]
    module.main()


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
