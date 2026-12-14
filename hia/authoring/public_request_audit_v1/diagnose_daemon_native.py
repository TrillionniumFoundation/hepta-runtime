#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run real HIA query components against the complete native audit process.

The retained external socket observer creates actual Linux descriptors and
leases. Parameters, packets, reply identity checks and all audit/store policy
execute as HIA. This is development evidence, not root route or cold admission.
"""
from __future__ import annotations

import argparse
import ast
import base64
import ctypes
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import time
import types

HERE = 'authoring/public_request_audit_v1/'
HEPTA = 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
HEPTA_TREE = '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
CURRENT = '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
PRIOR = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
LOADER = 'authoring/public_process_wait_v1/diagnose_native.py'
LOADER_SHA = 'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'
ROLES = ('session', 'files', 'records', 'archive', 'layout', 'retention', 'root', 'scan',
         'write', 'recovery', 'leases', 'open', 'response', 'metadata', 'intent', 'history',
         'archive_query', 'batch', 'index', 'index_tree', 'json')
MASK = (1 << 64) - 1


def need(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def changed(raw, at, value):
    return raw[:at] + words(value) + raw[at + 8:]


def module(path, raw):
    result = types.ModuleType('request_audit_live_' + path.stem)
    result.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), result.__dict__)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'build', 'compiler', 'compiler-source-report', 'observer', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
         'isolated -I -B execution without assertion removal required')
    for name in ('runtime', 'hepta', 'build', 'compiler', 'compiler_source_report', 'observer'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.monotonic_ns()
    captured, artifacts, cases, controls, calls = {}, {}, [], [], []
    report = {'schema': 'hepta.runtime.public-request-audit-live-native-development.v1',
              'status': 'NOT_COMPLETED', 'cases': cases, 'controls': controls,
              'original_query_seconds': 3, 'original_rust_differential_executed': False,
              'root_audit_lifecycle_integrated': False, 'scope_annotation_integrated': False,
              'public_route_registered': False, 'public_route_qualified': False,
              'complete_cold_qualified': False, 'installed_qualified': False,
              'production_activated': False}

    def read(path):
        path = Path(path).absolute()
        before = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
             and before.st_nlink == 1, 'canonical single-link file required: ' + str(path))
        raw = path.read_bytes()
        after = path.lstat()
        need(all(getattr(before, k) == getattr(after, k) for k in
                 ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')),
             'file changed while reading: ' + str(path))
        need(path not in captured or captured[path] == raw, 'captured source changed: ' + str(path))
        captured[path] = raw
        return raw

    def save(path, raw):
        path.write_bytes(raw)
        need(path.read_bytes() == raw, 'written artifact readback differs')
        artifacts[str(path.relative_to(args.output))] = pin(raw)

    def git(*command):
        return subprocess.check_output(['git', '-C', str(args.hepta), *command], timeout=20)

    images, audit_images, children = {}, {}, []
    try:
        read(Path(__file__))
        need(git('rev-parse', 'HEAD').decode().strip() == HEPTA
             and git('rev-parse', 'HEAD^{tree}').decode().strip() == HEPTA_TREE
             and git('status', '--porcelain', '--untracked-files=no') == b'',
             'fixed original invocation tree differs')
        original = read(args.runtime / LOADER)
        need(pin(original) == {'bytes': 28217, 'sha256': LOADER_SHA}, 'complete original loader differs')
        old = ("COMPILER_SHA = '" + PRIOR + "'").encode()
        new = ("COMPILER_SHA = '" + CURRENT + "'").encode()
        derived = read(args.build / 'current_development_loader.py')
        guards = lambda raw: [ast.dump(n, include_attributes=False) for n in ast.walk(ast.parse(raw))
                              if isinstance(n, (ast.Assert, ast.Raise))]
        need(original.count(old) == 1 and derived.replace(new, old, 1) == original
             and guards(derived) == guards(original), 'original loader inverse/guards differ')
        loader = module(args.build / 'current_development_loader.py', derived)
        inputs = loader.Inputs()
        compiler, observer = read(args.compiler), read(args.observer)
        provenance = json.loads(read(args.compiler_source_report))
        need(pin(compiler) == {'bytes': 646696, 'sha256': CURRENT}
             and pin(observer)['sha256'] == '830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30',
             'current development compiler/observer differs')
        need(provenance['source_head'] == '8ed33852635c95d57d0f3460f93cf3d9f337c614'
             and provenance['source']['sha256'] == '0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
             and provenance['three_generations_byte_identical'] is True
             and provenance['whole_cold_qualified'] is False
             and pin(git('show', provenance['source_head'] + ':examples/hia_bootstrap/selfhost.hepta')) == provenance['source'],
             'actual current compiler provenance differs')
        need([row['label'] for row in provenance['generations']] == ['B1', 'B2', 'B3'],
             'three actual generations required')
        for row in provenance['generations']:
            receipt = row['receipt']
            need(read(receipt['produced_image']) == compiler and receipt['status'] == 'returned'
                 and receipt['abi_status'] == 0 and receipt['source_unchanged'] is True
                 and receipt['forbidden_compiler_modules_loaded'] == []
                 and receipt['produced_sha256'] == CURRENT
                 and receipt['input_sha256'] == provenance['source']['sha256']
                 and receipt['limits']['output_capacity'] == receipt['limits']['workspace_bytes'] == 1 << 20,
                 'original generation guard differs')
        build = json.loads(read(args.build / 'BUILD.json'))
        build_rows = json.loads(read(args.build / 'IMAGES.json'))
        need(build['status'] == 'DEVELOPMENT_NATIVE_BUILD_PASS' and build['fresh_compiles'] == 22
             and build['roles'] == list(ROLES) and build['complete_cold_qualified'] is False
             and set(build_rows) == set(ROLES) | {'packer'}, 'complete fresh native build required')
        audit_images = {role: loader.Image(row, inputs) for role, row in build_rows.items()}
        template = json.loads(read(args.build / 'template.stdout'))
        prefix = base64.b64decode(template['prefix'], validate=True)
        pieces = {role: read(build_rows[role]['image']) for role in ROLES}
        expected = bytearray(prefix)
        size = len(prefix) + sum(map(len, pieces.values()))
        struct.pack_into('<QQ', expected, 96, size, size)
        at = len(prefix)
        for role in ROLES:
            hole = template['holes'][role]
            struct.pack_into('<I', expected, hole, at - hole - 4)
            need(build['component_extents'][role] == {'offset': at, **pin(pieces[role])},
                 'complete native role extent differs')
            at += len(pieces[role])
        expected += b''.join(pieces.values())
        executable = Path(build['actual_executable']['path'])
        executable_bytes = read(executable)
        need(executable.parent == args.build and executable_bytes == expected
             and build['actual_executable'] == {'path': str(executable), **pin(executable_bytes)},
             'complete independent audit ELF readback differs')
        need(read(args.build / 'packer.input.bin') == b'HIARAU05' + words(*(len(pieces[r]) for r in ROLES))
             + b''.join(pieces.values()), 'actual packer borrowed input differs')
        report.update(daemon_build=pin(read(args.build / 'BUILD.json')),
                      daemon_executable=pin(executable_bytes), compiler=pin(compiler),
                      all_original_loader_guards_retained=True, entire_daemon_elf_reconstructed=True)

        author_path = args.runtime / HERE / 'author.py'
        author = module(author_path, read(author_path))
        outputs = author.derive(args.runtime, args.hepta)
        for name, raw in outputs.items():
            need(read(args.runtime / HERE / 'generated' / name) == raw, 'complete HIA author replay differs')
        # These are the complete original external observers, not copied or
        # edited host implementations of the audit policy being measured.
        for name in ('tests/hia_request_audit_native_support.py', 'tests/hia_metadata_batch_native_support.py',
                     'tools/generate_hia_mcp_request_audit_batch_common.py'):
            need(read(args.hepta / name) == git('show', HEPTA + ':' + name),
                 'complete original external observer changed: ' + name)
        sys.path.insert(0, str(args.hepta))
        from tests.hia_metadata_batch_native_support import MetadataAudit
        from tests.hia_request_audit_native_support import good
        from tools.qualify_hia_selfhost import compile_stage
        rows = {}
        for role, stem in [('params', 'params'), ('packet', 'query_packet'), ('response', 'query_response')]:
            source = args.runtime / HERE / 'generated' / ('public_request_audit_' + stem + '_v1.hepta')
            folder = args.output / role
            folder.mkdir()
            raw = read(source)
            image, receipt = compile_stage(folder, 'native', args.compiler, raw, flat_observer=observer)
            rows[role] = {'source': str(source), 'source_sha256': pin(raw)['sha256'],
                          'image': str(image), 'image_sha256': receipt['produced_sha256'],
                          'compile_receipt': str(folder / 'native.receipt.json')}
            images[role] = loader.Image(rows[role], inputs)
        save(args.output / 'IMAGES.json', encode(rows))
        wire = args.output / 'wire'
        wire.mkdir()
        native_calls = args.output / 'native-calls'
        native_calls.mkdir()

        def call(role, raw, capacity=8192):
            output = loader.Buffer(capacity)
            work = loader.Buffer(1 << 20 if role == 'params' else 0)
            try:
                ctypes.memset(output.address, 0x5a, capacity)
                if work.size:
                    ctypes.memset(work.address, 0, work.size)
                result = images[role].call(raw, output, work)
                actual = output.read()
                index = len(calls) + 1
                stem = f'{index:04d}-{role}'
                save(native_calls / (stem + '.input.bin'), raw)
                save(native_calls / (stem + '.output.bin'), actual)
                calls.append({'role': role, 'result': result, 'input': pin(raw), 'output': pin(actual)})
                return result, actual
            finally:
                output.close()
                work.close()

        def project(kind, raw, slot, generation):
            request = b'PRARES01' + words(kind, slot, generation, len(raw), 0, 0, 0) + raw
            code, output = call('response', request, 65792)
            need(256 <= code <= 65792 and output[:8] == b'RQAQR001' and word(output, 16) == kind
                 and word(output, 24) == code - 256 and output[56:256] == bytes(200),
                 'actual HIA response projection refused valid daemon reply')
            status = word(output, 8)
            if status != 2:
                need(status == word(raw, 24) and word(output, 32) == word(raw, 32)
                     and word(output, 40) == slot and word(output, 48) == generation
                     and output[256:code] == raw[64:], 'HIA changed response identity or complete body')
            else:
                need(kind == 3 and code == 256 and word(output, 32) == 0,
                     'predecessor disposition exposed a body')
            return status, output[256:code]

        def query(a, kind, label, *, owner='a' * 64, slot=0, generation=1,
                  worker=None, params=None, entered=None, deadline=None, expect_closed=False):
            params = {} if params is None else params
            payload = json.dumps(params, sort_keys=True, separators=(',', ':')).encode()
            code, typed = call('params', b'RQAPQ001' + words(len(payload), kind) + payload)
            need(code == 256 and typed[:8] == b'RQAPR001' and word(typed, 8) == 0,
                 'valid actual query parameters refused')
            typed = typed[:256 + word(typed, 32)]
            path = os.fsencode(a.root)
            worker = os.getpid() if worker is None else worker
            now = 0 if kind == 3 else time.monotonic_ns() if entered is None else entered
            end = 0 if kind == 3 else now + 3_000_000_000 if deadline is None else deadline
            context = b'PRACTX01' + words(1, a.rootfd, a.fd, slot, worker, generation,
                a.controller, len(path), *divmod(now, 1_000_000_000),
                *divmod(end, 1_000_000_000), 1, 0, 0) + path
            authority = b'HROWR001' + words(0) + owner.encode()
            request = b'PRAQRY01' + words(kind, len(typed), len(context), len(authority), 0, 0, 0)
            code, output = call('packet', request + typed + context + authority)
            need(code == 512 + len(path), 'valid actual query packet refused')
            packet = output[:code]
            kwargs = {'slot': slot, 'gen': generation, 'worker': worker, 'owner': owner,
                      'limit': params.get('limit') or 32, 'after_id': params.get('after_id')}
            before = time.monotonic_ns()
            if kind == 3:
                need(packet == a.history_frame(**kwargs), 'packet differs from complete original history fixture')
                row = a.history_exchange(label, packet)
                stem = f'{a.count:04d}-{label}'
            else:
                item = a.private(label, kind=kind, entered_ns=now, deadline_ns=end, **kwargs)
                need(packet == item['frame'], 'packet differs from complete original private query fixture')
                item['frame'] = packet
                a.send(item)
                if expect_closed:
                    # The complete original private-channel tests require a
                    # bad worker capability to be closed without any common
                    # or private reply. Do not send it through the original
                    # successful-response observer or invent an error frame.
                    actual = item['reader'].recv(65601)
                    item['reader'].close()
                    save(a.evidence / (item['stem'] + '.output.bin'), actual)
                    need(actual == b'', 'invalid private worker capability emitted a reply')
                    request = b'PRARES01' + words(kind, slot, generation, 0, 0, 0, 0)
                    result, _ = call('response', request, 65792)
                    need(result == 0xffffffff, 'HIA accepted closed-peer EOF as a response')
                    need(time.monotonic_ns() - before < 3_000_000_000,
                         'private refusal exceeded the original query bound')
                    controls.append({'label': label, 'peer_closed_without_reply': True,
                                     'native_empty_reply_refused': True})
                    return None, actual
                row = a.receive(item)
                stem = item['stem']
            elapsed = time.monotonic_ns() - before
            actual = (a.evidence / (stem + '.output.bin')).read_bytes()
            status, body = project(kind, actual, slot, generation)
            need(status == row['status'] and body.decode() == row['text'], 'original observer/projected body differ')
            if kind != 3:
                need(elapsed < 3_000_000_000, 'original three-second actual query bound exceeded')
            cases.append({'label': label, 'kind': kind, 'owner': owner, 'parameters': params,
                          'response': row, 'wire': pin(actual), 'packet': pin(packet), 'elapsed_ns': elapsed})
            return row, actual

        records = {}

        def admitted(a, owner, tool, slot=0, generation=1, worker=None):
            begin = good(a.begin(slot=slot, gen=generation, worker=worker, owner=owner, tool=tool))
            need(begin['id'] not in records and begin['elapsed_present'] == 0,
                 'new admission identity or initial elapsed differs')
            records[begin['id']] = {'owner': owner, 'tool_name': tool, 'state': 'accepted',
                'request_id': begin['id'], 'accepted_unix_ms': begin['accepted'], 'elapsed_ms': None}
            return begin

        def completed(a, ticket, completion, worker=None):
            finish = good(a.finish(ticket, completion=completion, worker=worker))
            need(finish['id'] == ticket['id'] and finish['elapsed_present'] == 1,
                 'actual completion identity or elapsed differs')
            records[ticket['id']].update(state=('unknown', 'completed', 'failed')[completion],
                                       elapsed_ms=finish['elapsed'])
            return finish

        def owned(owner, hot=False):
            ordered = sorted((r for r in records.values() if r['owner'] == owner),
                             key=lambda r: (r['accepted_unix_ms'], r['request_id']))
            if hot:
                ordered = ordered[-128:]
            return [{k: v for k, v in r.items() if k != 'owner'} for r in ordered]

        def expected_page(kind, owner, params):
            rows = owned(owner, hot=kind == 3)
            cursor = params.get('after_id')
            start = 0 if cursor is None else next(i for i, r in enumerate(rows) if r['request_id'] == cursor) + 1
            page = rows[start:start + (params.get('limit') or 32)]
            next_id = page[-1]['request_id'] if start + len(page) < len(rows) else None
            if kind == 3:
                return {'automatic_operation_retry': False, 'cross_session_resume': False,
                    'history_is_live': True, 'next_after_id': next_id, 'requests': page,
                    'retention': {'global': 512, 'per_session': 128}, 'session_scope': 'native_mcp_session_only',
                    'status_semantics': 'native_request_dispatch_observation_not_side_effect_delivery_or_business_success'}
            return {'archive_retention': 'no_automatic_metadata_eviction', 'automatic_operation_retry': False,
                'contains_parameters_or_output': False,
                'coverage': 'metadata_retained_at_archive_introduction_and_subsequent_admitted_requests',
                'history_is_live': True, 'next_after_id': next_id, 'requests': page, 'total': len(rows)}

        def page(a, kind, label, owner='a' * 64, params=None):
            params = {} if params is None else params
            row, raw = query(a, kind, label, owner=owner, params=params)
            need(good(row)['value'] == expected_page(kind, owner, params),
                 'complete original metadata page contract differs: ' + label)
            return row, raw

        def usage(a, label, owner='a' * 64):
            row, raw = query(a, 5, label, owner=owner)
            rows = owned(owner)
            counts = {}
            for r in rows:
                counts[r['tool_name']] = counts.get(r['tool_name'], 0) + 1
            times = [r['accepted_unix_ms'] for r in rows]
            expected = {'active': sum(r['state'] == 'accepted' for r in rows),
                'completed': sum(r['state'] == 'completed' for r in rows),
                'failed': sum(r['state'] == 'failed' for r in rows),
                'unknown': sum(r['state'] == 'unknown' for r in rows),
                'contains_parameters_or_output': False,
                'coverage': 'metadata_retained_at_archive_introduction_and_subsequent_admitted_requests',
                'first_accepted_unix_ms': min(times) if times else None,
                'last_accepted_unix_ms': max(times) if times else None,
                'retention': 'archive_metadata_not_evicted_with_hot_cache', 'schema': 'hepta-private-usage-v1',
                'scope': 'same_verified_credential_or_native_session',
                'semantics': 'dispatch_observation_not_transport_delivery_or_business_success',
                'tool_counts': counts, 'total_requests': len(rows)}
            need(good(row)['value'] == expected, 'complete original usage contract differs: ' + label)
            return row, raw

        with MetadataAudit(args.output / 'state', executable, wire) as a:
            good(a.prepare())
            a.lease(0)
            page(a, 3, 'empty-history')
            page(a, 4, 'empty-archive')
            usage(a, 'empty-usage')
            first = admitted(a, 'a' * 64, 'process_wait', generation=11)
            page(a, 3, 'active-history')
            usage(a, 'active-usage')
            duplicate = a.begin(slot=0, gen=11, owner='a' * 64, tool='file_info')
            need(duplicate['status'] != 0 and duplicate['reason'] == 29, 'live slot overwrite accepted')
            wrong = dict(first, generation=12)
            stale = a.finish(wrong, completion=1)
            need(stale['status'] != 0 and stale['reason'] == 29, 'stale completion accepted')
            controls += [{'label': 'live-slot-overwrite', 'response': duplicate},
                         {'label': 'stale-completion', 'response': stale}]
            completed(a, first, 1)
            for index, state in enumerate((2, 0), 12):
                ticket = admitted(a, 'a' * 64, 'file_info', generation=index)
                completed(a, ticket, state)
            a.lease(1)
            other = admitted(a, 'b' * 64, 'view', slot=1, generation=21)
            completed(a, other, 2)
            a.release(1)
            for owner in ('a' * 64, 'b' * 64):
                page(a, 3, 'owner-history-' + owner[0], owner)
                page(a, 4, 'owner-archive-' + owner[0], owner)
                usage(a, 'owner-usage-' + owner[0], owner)
            for kind in (3, 4):
                row, _ = query(a, kind, 'foreign-cursor-' + str(kind),
                               params={'after_id': other['id'], 'limit': 1})
                # The complete frozen Rust metadata_query_public_error maps
                # every non-deadline archive error to this exact generic text.
                # History alone retains its distinct unavailable-cursor error.
                reason = 33 if kind == 3 else 38
                text = ('request history cursor expired or unavailable to this session' if kind == 3
                        else 'archive index preparing or validation unavailable; repeat only this metadata query')
                need(row['status'] == 1 and row['reason'] == reason and row['text'] == text
                     and other['id'] not in row['text'], 'original private cursor refusal differs')
            row, _ = query(a, 3, 'missing-kernel-lease', slot=31)
            need(row['status'] == 1 and row['reason'] == 29, 'missing real lease accepted')
            query(a, 4, 'wrong-worker', worker=a.proc.pid, expect_closed=True)
            usage(a, 'fresh-query-after-private-refusal')

            # A separate real process owns slot two. Closing its control pipe
            # ends only that process; the audit owner must expose Unknown.
            ready_r, ready_w = os.pipe()
            stop_r, stop_w = os.pipe()
            child_code = 'import fcntl,os,sys;fd,r,w=map(int,sys.argv[1:]);fcntl.lockf(fd,fcntl.LOCK_EX,1,66,os.SEEK_SET);os.write(w,b"R");os.close(w);os.read(r,1);os.close(r)'
            child = subprocess.Popen([sys.executable, '-I', '-B', '-c', child_code,
                                      str(a.fd), str(stop_r), str(ready_w)],
                                     pass_fds=(a.fd, stop_r, ready_w), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            children.append(child)
            os.close(stop_r)
            os.close(ready_w)
            need(os.read(ready_r, 1) == b'R', 'actual independent worker did not acquire lease')
            os.close(ready_r)
            abandoned = admitted(a, 'a' * 64, 'host_health', slot=2, generation=31, worker=child.pid)
            usage(a, 'independent-worker-active')
            os.close(stop_w)
            need(child.wait(timeout=5) == 0 and child.stderr.read() == b'', 'independent lease holder failed')
            child.stderr.close()
            records[abandoned['id']]['state'] = 'unknown'
            usage(a, 'released-worker-unknown')
            refused = a.finish(abandoned, completion=1, worker=child.pid)
            need(refused['status'] != 0 and refused['reason'] == 29,
                 'completion was invented after real lease loss')
            controls.append({'label': 'lease-loss-keeps-unknown', 'response': refused})
            page(a, 4, 'cancelled-archive')

            entered = time.monotonic_ns() - 5_000_000_000
            row, raw = query(a, 4, 'expired-original-deadline', entered=entered,
                             deadline=entered + 3_000_000_000)
            need(row['status'] == 1 and row['reason'] == 37,
                 'original expired deadline was renewed or accepted')
            controls.append({'label': 'original-deadline-never-renewed', 'response': row})

            # Exercise the real 128-record owner retention boundary. Archive
            # records and per-tool totals must survive hot-history eviction.
            while len(owned('a' * 64)) < 129:
                generation = 1000 + len(records)
                ticket = admitted(a, 'a' * 64, 'process_status', generation=generation)
                completed(a, ticket, 1)
                if len(owned('a' * 64)) % 32 == 0:
                    print(json.dumps({'retained_native_admissions': len(owned('a' * 64))}), flush=True)
            for kind, count in ((3, 128), (4, 129)):
                cursor = None
                observed = []
                while True:
                    params = {'limit': 32}
                    if cursor is not None:
                        params['after_id'] = cursor
                    row, raw = page(a, kind, 'retained-page-' + str(kind) + '-' + str(len(observed)), params=params)
                    observed.extend(row['value']['requests'])
                    cursor = row['value']['next_after_id']
                    if cursor is None:
                        break
                need(len(observed) == count and observed == owned('a' * 64, hot=kind == 3),
                     'independent retained pagination differs')
            oldest = owned('a' * 64)[0]['request_id']
            row, _ = query(a, 3, 'evicted-hot-cursor', params={'after_id': oldest})
            need(row['status'] == 1 and row['reason'] == 33, 'evicted hot cursor accepted')
            page(a, 4, 'retained-archive-cursor', params={'after_id': oldest, 'limit': 1})
            usage(a, 'archive-totals-after-eviction')
            usage(a, 'queries-do-not-admit-themselves')
            page(a, 3, 'other-owner-after-eviction', 'b' * 64)
            _, history_raw = page(a, 3, 'response-control-history')
            _, archive_raw = page(a, 4, 'response-control-archive')
            _, usage_raw = usage(a, 'response-control-usage')
            a.release(0)

        need(a.proc.returncode == 0, 'actual native daemon did not exit normally after peer close')
        report['actual_daemon_exit_code'] = a.proc.returncode

        # The complete actual responses above become boundary inputs. Only
        # their protocol bytes are changed; no daemon state is fabricated.
        for kind, raw in ((3, history_raw), (4, archive_raw), (5, usage_raw)):
            request = b'PRARES01' + words(kind, 0, 1, len(raw), 0, 0, 0) + raw
            for offset, value in ((0, 0), (8, 6), (16, 32), (24, 0), (32, len(raw) - 1),
                                  (40, 1), (64, 0), (72, 3), (80, len(raw) - 1),
                                  (88, 2), (96, 1), (104, 32), (112, 0), (120, 1)):
                code, _ = call('response', changed(request, offset, value), 65792)
                need(code == 0xffffffff, 'corrupted response header accepted')
                controls.append({'label': 'response-field-refusal', 'kind': kind, 'offset': offset, 'value': value})
            for offset, value in ((104, 1), (112, 2)):
                code, output = call('response', changed(request, offset, value), 65792)
                need((code == 256 and word(output, 8) == 2) if kind == 3 else code == 0xffffffff,
                     'history predecessor/private reply identity boundary differs')
                controls.append({'label': 'reply-generation-isolation', 'kind': kind, 'offset': offset})
            code, _ = call('response', request, 255)
            need(code == 0xfffffffe, 'short response output accepted')
            controls.append({'label': 'response-short-output', 'kind': kind})
            for size in (0, 63, 64, 127, len(request) - 1):
                code, _ = call('response', request[:size], 65792)
                need(code == 0xffffffff, 'truncated response input accepted')
                controls.append({'label': 'response-short-input', 'kind': kind, 'size': size})
        control_rows = sorted(wire.glob('*-begin.output.bin'))
        need(control_rows, 'actual begin response required for predecessor check')
        control = control_rows[0].read_bytes()
        request = b'PRARES01' + words(3, 0, 1, len(control), 0, 0, 0) + control
        code, output = call('response', request, 65792)
        need(code == 256 and word(output, 8) == 2, 'valid actual predecessor was not drained')
        same = changed(request, 24, word(control, 96))
        code, _ = call('response', same, 65792)
        need(code == 0xffffffff, 'control reply mistaken for current history response')
        for offset, value in ((72, 2), (80, 3), (88, 3), (104, 63), (112, 2),
                              (136, 2), (168, 257), (176, 1), (184, 1), (568, 1)):
            code, _ = call('response', changed(request, offset, value), 65792)
            need(code == 0xffffffff, 'invalid control predecessor drained as valid')
            controls.append({'label': 'control-predecessor-refusal', 'offset': offset, 'value': value})

        # Read original persisted records independently of the process replies.
        persisted = {}
        for directory in ('request-archive-v11', 'request-archive-v12'):
            path = args.output / 'state' / directory
            if not path.exists():
                continue
            for member in path.rglob('*.json'):
                meta = member.lstat()
                need(stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode) == 0o600
                     and meta.st_uid == os.getuid() and meta.st_nlink == 1,
                     'real durable record descriptor custody differs')
                raw = member.read_bytes()
                value = json.loads(raw)
                need(set(value) == {'request_id', 'owner', 'tool_name', 'state', 'accepted_unix_ms', 'elapsed_ms'},
                     'durable record leaked public parameters/output or changed schema')
                need(member.name == value['request_id'] + '.json' and value['request_id'] not in persisted,
                     'duplicate or mismatched durable record identity')
                persisted[value['request_id']] = value
                artifacts[str(member.relative_to(args.output))] = pin(raw)
        need(persisted == records, 'complete actual archive differs from admitted/completed observations')
        inputs.recheck()
        for path, raw in captured.items():
            need(read(path) == raw, 'terminal source/artifact custody differs')
        report.update(status='PASS', native_component_calls=len(calls), fresh_query_compiles=3,
            live_query_count=len(cases), boundary_control_count=len(controls),
            actual_admitted_records=len(records), actual_hot_owner_records=128,
            actual_archive_owner_records=129, independent_worker_lease_executed=True,
            lease_loss_preserves_unknown=True, original_deadline_preserved=True,
            metadata_self_admission_count=0, owner_cursor_isolation_executed=True,
            actual_daemon_executed=True, original_socket_observers_unchanged=True)
        save(args.output / 'NATIVE_CALLS.json', encode(calls))
        save(args.output / 'EXPECTED_RECORDS.json', encode(records))
        print(json.dumps({k: report[k] for k in ('status', 'native_component_calls', 'live_query_count',
              'actual_admitted_records', 'boundary_control_count', 'complete_cold_qualified')}), flush=True)
    except BaseException as error:
        report.update(status='FAILED', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
        for image in [*images.values(), *audit_images.values()]:
            image.close()
        report.update(elapsed_ns=time.monotonic_ns() - started,
                      source_inputs={str(path): pin(raw) for path, raw in captured.items()},
                      artifacts=artifacts)
        (args.output / 'REPORT.json').write_bytes(encode(report))


if __name__ == '__main__':
    main()
