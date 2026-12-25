# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Durable finite qualification observations; never creates scientific labels."""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import resource
import time
from snapshot_contract import need, pin


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def sync_folder(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def fresh_file(path, raw):
    need(type(raw) is bytes and len(raw) <= 8 * 1024**2, 'bounded private evidence file')
    with path.open('xb') as stream:
        need(stream.write(raw) == len(raw), 'complete evidence write')
        stream.flush()
        os.fsync(stream.fileno())
    sync_folder(path.parent)
    return pin(raw)


def atomic_json(path, value):
    raw = encoded(value)
    need(len(raw) <= 4 * 1024**2, 'bounded aggregate evidence')
    temporary = path.with_name(path.name + '.pending')
    fresh_file(temporary, raw)
    os.replace(temporary, path)
    sync_folder(path.parent)
    return pin(raw)


def usage():
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (time.process_time(), time.monotonic(), child.ru_utime + child.ru_stime)


class Evidence:
    def __init__(self, root, initial):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, exist_ok=False)
        self.state = deepcopy(initial)
        self.state.update(completed=False, active_operation=None, checks=[], phases=[], artifacts=[])
        self.sequence = 0
        self.start = usage()
        self.reserve = self.root / 'TERMINAL_METADATA_RESERVE.private.bin'
        fresh_file(self.reserve, bytes(512 * 1024))
        self.flush()

    def flush(self):
        current = usage()
        self.state['costs_so_far'] = {'host_CPU_seconds': current[0] - self.start[0],
            'wall_seconds': current[1] - self.start[1], 'child_CPU_seconds': current[2] - self.start[2],
            'terminal_persistence_not_in_these_values': True}
        atomic_json(self.root / 'SUMMARY.json', self.state)

    def artifact(self, name, value):
        need(Path(name).name == name, 'one relative evidence filename')
        raw = value if type(value) is bytes else encoded(value)
        identity = fresh_file(self.root / name, raw)
        record = {'file': name, **identity}
        self.state['artifacts'].append(record)
        return record

    @contextmanager
    def phase(self, name, bounds):
        self.sequence += 1
        self.state['active_operation'] = {'phase': name, 'unfinished_bounds': deepcopy(bounds)}
        self.artifact(str(self.sequence).zfill(3) + '_' + name + '_INTENT.json',
                      self.state['active_operation'])
        self.flush()
        started = usage()
        completed = False
        try:
            yield
            completed = True
        finally:
            current = usage()
            self.state['phases'].append({'phase': name, 'completed': completed,
                'host_CPU_seconds': current[0] - started[0], 'wall_seconds': current[1] - started[1],
                'child_CPU_seconds': current[2] - started[2]})
            if completed:
                self.state['active_operation'] = None
            self.flush()

    def check(self, name, condition, details=None):
        need(type(condition) is bool and condition, 'qualification failed: ' + name)
        self.state['checks'].append({'name': name, 'passed': True, 'details': details})
        self.flush()

    def refused(self, name, function, allowed):
        try:
            function()
        except allowed as error:
            self.check(name, True, {'rejection_type': type(error).__name__})
            return
        raise AssertionError('expected rejection did not occur: ' + name)

    def finish(self):
        # Release only our own preallocated metadata reserve, never another file.
        if self.reserve.is_file():
            self.reserve.unlink()
            sync_folder(self.root)
        self.flush()
        result = deepcopy(self.state)
        try:
            self.artifact('RESULT.json', result)
        except BaseException as error:
            self.state['completed'] = False
            self.state['terminal_persistence_failure'] = type(error).__name__
            raise
        finally:
            self.flush()


def load_fixed_head_inputs(spec, original_bridge, torch):
    """Only existing base/parent/ACT0 weights; no72 taps or labels are opened."""
    head_root = Path(spec['original_runtime']['snapshot_directory'])
    manifest = json.loads(original_bridge.read(head_root / 'MANIFEST.json', original_bridge.HEAD_SHA))
    need(manifest['latest_adapter_sha256'] == original_bridge.CURRENT_SHA,
         'existing base snapshot is bound to another current adapter')
    snapshots = {}
    for item in manifest['tensors']:
        raw = b''.join(original_bridge.read(head_root / p['name'], p['sha256']) for p in item['parts'])
        need(len(raw) == item['bytes'] and original_bridge.sha(raw) == item['sha256'],
             'complete original base/parent tensor differs')
        snapshots[item['name']] = original_bridge.tensor(torch, raw, item['shape'])
    act_path = Path(spec['act0']['manifest']['path'])
    act_manifest = json.loads(original_bridge.read(act_path, original_bridge.ACT0_SHA))
    act0 = {item['tensor']: original_bridge.tensor(torch,
                original_bridge.read(act_path.parent / item['f32_file'], item['f32_sha256']), item['shape'])
            for item in act_manifest['tensors']}
    need(set(act0) == {'act_head.0.weight', 'act_head.0.bias'}, 'complete ACT0 base required')
    return snapshots, act0
