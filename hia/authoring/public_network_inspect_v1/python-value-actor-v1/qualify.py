#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the pure HIA Value continuation and fixed children against Python."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
INVALID, SHORT, GROW, WORKSPACE_SHORT = 0xffffffff, 0xfffffffe, 0xffffffd0, 0xfffffffd
MAXIMUM = 0xffff0000
HERE = Path(__file__).resolve().parent


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def start(raw, depth=64, parse=128, dump=128):
    return b'NINVAQ01' + Q(1, 0, 0, 4300, depth, parse, dump, 0, 0, 0, len(raw)) + raw


def deliver(sequence, returned, payload):
    return b'NINVAQ01' + Q(2, sequence, returned, 0, 0, 0, 0, 0, 0, 0, len(payload)) + payload


def altered(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into('<Q', result, offset, value)
    return bytes(result)


def expected_value(reference):
    tag = {'NoneType': 0, 'bool': 2 if reference['truth'] else 1, 'int': 3,
           'float': 4, 'str': 5, 'list': 6, 'dict': 7}[reference['type_name']]
    payload = reference['python_value_json'].encode('ascii')
    return b'HPYJSR01' + Q(1, tag, int(reference['truth']), 0, len(payload), 2, len(payload)) + payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'actor_build', 'value_build', 'classifier_build', 'text_build',
                 'input_corpus', 'original', 'oracle', 'probe', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    parser.add_argument('--max-cases', type=int, default=0)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    assert 0 <= args.max_cases <= 448
    for name in ('hepta', 'actor_build', 'value_build', 'classifier_build', 'text_build',
                 'input_corpus', 'original', 'oracle', 'probe'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    captured = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw
        captured[path] = raw
        return raw

    for path in (Path(__file__), HERE / 'build.py', HERE / 'actor.pseudo', args.original, args.oracle,
                 args.probe, args.hepta / 'tests/hia_independent_vm.py', args.hepta / 'hepta/hia_agent_assembly.py',
                 args.hepta / 'hepta/hia_program_runtime.py'):
        read(path)
    assert identity(read(args.original)) == {'bytes': 21176, 'sha256': 'be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'}
    assert identity(read(args.oracle)) == {'bytes': 4024, 'sha256': '3d314ee9f9e595afd460720ad428042d382babe873d3525d36017ac2c7144c1a'}
    assert identity(read(args.probe)) == {'bytes': 6809, 'sha256': 'e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'}
    actor_build, value_build, classifier_build, text_build = [json.loads(read(path)) for path in
                                                            (args.actor_build, args.value_build, args.classifier_build, args.text_build)]
    member_keys = ('source', 'source_identity', 'image', 'image_identity', 'receipt')
    members = dict(value_build['members'], actor={key: actor_build[key] for key in member_keys},
                   classifier={key: classifier_build[key] for key in member_keys}, text=text_build['members']['text'])
    pins = {'actor': '11b41923f0eea86c436530dab0258b3ff73c6d2f70c58993a81e1e031bcf8d2d',
            'wire': 'cb91fe49d5f328bae6d758487b8688bca99de6d24c9f59743ae59431a21fbc58',
            'classifier': 'b6af3381a8fab306c150f4207fa4efbc59bb58000032389a2d1e640eae573bcc',
            'text': '57cf0b3545ad7cd48ad0620a05da0b71d7a8528f6fe01e33269b275047b2a86e',
            'value': '23b1f1117f15e303526402c75fa0fa43f354ac98823d1b88fe282c152be1bbc2'}
    for build in (actor_build, value_build):
        for path, pin in build['inputs'].items():
            assert identity(read(Path(path))) == pin
        assert identity(read(Path(build['compiler']))) == build['compiler_identity']
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner, _View
    from tests.hia_independent_vm import IndependentMachine
    programs = {}
    for name, member in members.items():
        raw = read(Path(member['source']))
        assert identity(raw) == member['source_identity'] and member['source_identity']['sha256'] == pins[name]
        assert identity(read(Path(member['image']))) == member['image_identity']
        assert member['receipt']['status'] == 'returned' and member['receipt']['abi_status'] == 0
        assert member['receipt']['source_unchanged'] and member['receipt']['forbidden_compiler_modules_loaded'] == []
        programs[name] = assemble_program(raw)
    corpus = read(args.input_corpus)
    assert identity(corpus) == {'bytes': 85015, 'sha256': '753525388ecbc77bbeb2cb96dfe3c3d3fa2c7735c58a93116acbf835403d1823'}
    cases = [json.loads(line) for line in corpus.splitlines()]
    assert len(cases) == 448
    if args.max_cases:
        cases = cases[:args.max_cases]
    request_bytes = b''.join((json.dumps(item, sort_keys=True, ensure_ascii=True) + '\n').encode() for item in cases)
    (args.output / 'original.request.jsonl').write_bytes(request_bytes)
    original = subprocess.run([sys.executable, '-I', '-B', str(args.oracle), str(args.original)],
                              input=request_bytes, capture_output=True, timeout=90)
    (args.output / 'original.stdout.jsonl').write_bytes(original.stdout)
    (args.output / 'original.stderr.log').write_bytes(original.stderr)
    assert original.returncode == 0 and not original.stderr, original.stderr
    reference = [json.loads(line) for line in original.stdout.splitlines()]
    assert len(reference) == len(cases)
    for item, result in zip(cases, reference):
        assert result['label'] == item['label'] and result['python_value_json'] is not None
        assert result['profile']['default_integer_digits'] == 4300
        assert result['profile']['original_function_sha256'] == 'bc8de462825a348c04cbf16538a3f35c369fa668f23da23eb5e26a83a4fe0b25'
    observations, chains, controls = [], [], []

    def execute(member_name, raw, label, output, workspace, domain='pure_native_chain', expected_code=None,
                unchanged=False):
        owners = [_Owner(1, bytearray(raw)), _Owner(2, bytearray(output)), _Owner(3, bytearray(workspace))]
        program = programs[member_name]
        machine = IndependentMachine(program, 64_000_000, 8 << 20, None, 128)
        returned = machine.invoke(machine.functions['f0'], [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
        vm_output, vm_workspace = bytes(owners[1].data), bytes(owners[2].data)
        assert bytes(owners[0].data) == raw
        folder = args.output / (f'{len(observations):04d}-' + label + '-' + member_name)
        folder.mkdir()
        for name, data in [('input.bin', raw), ('output-initial.bin', output), ('workspace-initial.bin', workspace),
                           ('vm-output.bin', vm_output), ('vm-workspace.bin', vm_workspace)]:
            (folder / name).write_bytes(data)
        member = members[member_name]
        request = {'format': 'flat-x86-64-continuation-v1', 'source': str(folder / 'input.bin'),
                   'source_sha256': identity(raw)['sha256'], 'image': member['image'],
                   'image_sha256': member['image_identity']['sha256'], 'capacity': len(output), 'workspace_size': len(workspace),
                   'output_initial': str(folder / 'output-initial.bin'), 'output_initial_sha256': identity(output)['sha256'],
                   'workspace_initial': str(folder / 'workspace-initial.bin'), 'workspace_initial_sha256': identity(workspace)['sha256'],
                   'output': str(folder / 'output.bin'), 'workspace': str(folder / 'workspace.bin')}
        (folder / 'request.json').write_text(json.dumps(request, sort_keys=True, indent=2) + '\n')
        result = subprocess.run([sys.executable, '-I', '-B', str(args.probe), str(folder / 'request.json')], capture_output=True, timeout=20)
        (folder / 'stdout.log').write_bytes(result.stdout)
        (folder / 'stderr.log').write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr, (label, member_name, result.returncode, result.stderr)
        receipt = json.loads(result.stdout)
        actual_output, actual_workspace = (folder / 'output.bin').read_bytes(), (folder / 'workspace.bin').read_bytes()
        assert receipt['core_u32'] == returned, (label, member_name, 'native/VM status', receipt['core_u32'], returned)
        assert actual_output == vm_output and actual_workspace == vm_workspace, (label, member_name, 'native/VM whole buffers')
        assert receipt['artifact_sha256'] == member['image_identity']['sha256']
        assert receipt['runner_sha256'] == identity(read(args.probe))['sha256']
        assert receipt['source_unchanged'] and receipt['explicit_initial_buffers_verified']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        if expected_code is not None:
            assert returned == expected_code, (label, member_name, 'expected code', returned, expected_code)
        if returned < MAXIMUM:
            extent = 64 + U(actual_output, 56) if member_name == 'actor' else returned
            assert actual_output[extent:] == output[extent:], (label, 'tail')
        elif returned == GROW:
            assert actual_output[32:] == output[32:]
        if unchanged:
            assert actual_output == output and actual_workspace == workspace, (label, 'mutation on refusal')
        observations.append({'label': label, 'member': member_name, 'comparison_domain': domain, 'code': returned,
                             'input': identity(raw), 'initial_output': identity(output), 'initial_workspace': identity(workspace),
                             'output': identity(actual_output), 'workspace': identity(actual_workspace),
                             'native_receipt': identity(result.stdout), 'independent_vm_full_buffers_compared': True,
                             'source_unchanged': True})
        if len(observations) % 100 == 0:
            print(json.dumps({'native_calls_so_far': len(observations)}, sort_keys=True), flush=True)
        return returned, actual_output, actual_workspace

    def rejected(raw, output, workspace, label, expected=INVALID):
        code, out, work = execute('actor', raw, label, output, workspace, domain='private_refusal',
                                  expected_code=expected, unchanged=True)
        controls.append({'label': label, 'expected_code': expected, 'whole_buffers_unchanged': True})
        return code, out, work

    def child_call(frame, label):
        assert frame[:8] == b'NINVAR01' and U(frame, 8) == 2
        sequence, selector, capacity, work_size, code, size = struct.unpack_from('<6Q', frame, 16)
        assert sequence and selector in (1, 2, 3, 4) and code == 0
        assert 64 <= capacity <= 1 << 20 and 0 <= work_size <= 16 << 20
        assert 64 + size <= len(frame)
        child_input = frame[64:64 + size]
        member = {1: 'classifier', 2: 'text', 3: 'wire', 4: 'value'}[selector]
        returned, output, _ = execute(member, child_input, label, b'\xa5' * capacity, b'\x5a' * work_size)
        if returned < MAXIMUM:
            publication = output[:returned]
        elif returned == GROW:
            publication = output[:32]
        else:
            assert returned in (INVALID, SHORT, WORKSPACE_SHORT)
            publication = b''
        return deliver(sequence, returned, publication), selector, child_input

    def malformed_reply_checks(raw, selector, output, work, label):
        sequence, code, payload = U(raw, 16), U(raw, 24), raw[96:]
        bad = [('sequence', deliver(sequence + 1, code, payload)),
               ('return', deliver(sequence, code + 1, payload)),
               ('reserved', altered(raw, 32, 1)),
               ('magic', deliver(sequence, code, b'BADMAGIC' + payload[8:])),
               ('truncated', deliver(sequence, code, payload[:-1])),
               ('extra', deliver(sequence, code + 1, payload + b'!')),
               ('kind-or-version', altered(raw, 104, 0)),
               ('body-length', altered(raw, 120 if selector in (1, 2) else 152,
                                       U(raw, 120 if selector in (1, 2) else 152) + 1))]
        if selector == 1:
            bad += [('status', altered(raw, 112, 3)), ('depth', altered(raw, 128, U(work, 80) + 1)),
                    ('nonfinite', altered(raw, 144, 2))]
        elif selector == 2:
            bad += [('operation', altered(raw, 112, 2)),
                    ('opening-quote', raw[:128] + b'!' + raw[129:])]
        elif selector == 3:
            bad += [('auxiliary', altered(raw, 120, 1)), ('parse-budget', altered(raw, 128, U(work, 88) + 1)),
                    ('compare-budget', altered(raw, 144, 1))]
            if len(raw) >= 164:
                bad += [('invalid-codepoint', raw[:160] + struct.pack('<I', 0x110000) + raw[164:]),
                        ('raw-surrogate', raw[:160] + struct.pack('<I', 0xd800) + raw[164:])]
        else:
            bad += [('type', altered(raw, 112, 8)), ('truth', altered(raw, 120, 2)),
                    ('bits', altered(raw, 128, 1)), ('encoding', altered(raw, 144, 1))]
            excess = b'"' + b'x' * U(work, 120) + b'"'
            oversized = b'HPYJSR01' + Q(1, 5, 1, 0, len(excess), 2, len(excess)) + excess
            bad.append(('publication-exceeds-requested-owner', deliver(sequence, len(oversized), oversized)))
        if len(payload) > (32 if selector == 2 else 64) and selector != 3:
            bad.append(('utf8-or-ascii', raw[:-1] + b'\xff'))
        for suffix, invalid in bad:
            rejected(invalid, output, work, label + '-' + str(selector) + '-' + suffix)

    def drive(raw, label, expected=None, depth=64, parse=128, dump=128, force_growth=False,
              adversarial=False, previous=None, pause_before_value=False):
        request = start(raw, depth, parse, dump)
        output = b'\xa5' * (64 if force_growth else 256 + 24 * len(raw))
        workspace = b'' if force_growth else b'\x5a' * (744 + 49 * len(raw) + 19)
        if previous is not None:
            output, workspace = previous
        first = len(observations)
        selected, sequences, events = [], [], []
        last_delivery = None
        for step in range(50):
            before_workspace = workspace
            returned, output, workspace = execute('actor', request, label + f'-step-{step}', output, workspace,
                                                  expected_code=64)
            assert output[:8] == b'NINVAR01'
            kind, sequence, selector, capacity, work_size, child_code, size = struct.unpack_from('<7Q', output, 8)
            assert 64 + size <= len(output)
            events.append({'kind': kind, 'sequence': sequence, 'selector': selector, 'size': size})
            if kind in (4, 5):
                assert sequence == selector == work_size == child_code == size == 0
                if kind == 4:
                    assert capacity > len(workspace) and workspace == before_workspace
                    workspace += b'\x5a' * (capacity - len(workspace))
                else:
                    assert capacity > len(output)
                    if U(request, 8) == 2:
                        assert U(workspace, 16) == U(before_workspace, 16) and U(workspace, 24) == 0
                    output += b'\xa5' * (capacity - len(output))
                continue
            if adversarial and last_delivery is not None:
                _, duplicate_out, duplicate_work = execute('actor', last_delivery, label + f'-duplicate-{step}',
                                                            output, workspace, domain='private_exact_duplicate', expected_code=64)
                assert duplicate_out == output and duplicate_work == workspace
                controls.append({'label': label + f'-duplicate-{step}', 'exact_current_publication_replayed': True,
                                 'whole_workspace_unchanged': True})
                changed = last_delivery[:-1] + bytes([last_delivery[-1] ^ 1])
                rejected(changed, output, workspace, label + f'-changed-duplicate-{step}')
            if kind in (0, 6):
                assert work_size == 0 and sequence == U(workspace, 16)
                assert capacity == 0 if kind == 0 else capacity in (0, 1)
                final = output[64:64 + size]
                assert U(workspace, 8) == 99 and U(workspace, 24) == 0
                if expected is not None:
                    assert kind == 0 and selector == 4 and child_code == len(final)
                    assert final == expected, (label, 'original final Value', final, expected)
                row = {'label': label, 'calls_begin': first, 'calls_end': len(observations), 'selectors': selected,
                       'sequences': sequences, 'actor_events': events, 'final_kind': kind, 'final': identity(final),
                       'terminal_reason': capacity,
                       'original_value_compared': expected is not None, 'data_dependent_child_selection_in_hia': True}
                return row, output, workspace, request
            assert kind == 2 and child_code == 0 and selector in (1, 2, 3, 4)
            assert not sequences or sequence > sequences[-1]
            assert U(workspace, 24) == sequence == U(workspace, 16)
            if pause_before_value and selector == 4:
                return {'pending_value': True, 'selectors': selected, 'sequence': sequence}, output, workspace, request
            if adversarial:
                rejected(start(raw), output, workspace, label + f'-start-active-{step}')
            request, observed_selector, child_input = child_call(output, label + f'-child-{step}')
            assert observed_selector == selector
            selected.append(selector)
            sequences.append(sequence)
            if adversarial:
                malformed_reply_checks(request, selector, output, workspace, label + f'-reply-{step}')
            last_delivery = request
            if force_growth:
                output = output[:64]
        raise AssertionError((label, 'finite pure-data protocol did not complete'))

    # These are private ABI checks. They do not assert original collector equivalence.
    valid_start = start(b'0')
    for size in (0, 63):
        rejected(valid_start, b'\xa5' * size, b'\x5a' * 1000, 'start-output-' + str(size), SHORT)
    bad_starts = [b'', valid_start[:95], b'BADMAGIC' + valid_start[8:], valid_start + b'x']
    for offset, value in [(8, 0), (8, 3), (16, 1), (24, 1), (32, 0), (32, 640),
                          (40, 0), (40, 20001), (48, 0), (48, 20001), (56, 0), (56, 20001),
                          (64, 1), (72, 1), (80, 1), (88, (1 << 64) - 1)]:
        bad_starts.append(altered(valid_start, offset, value))
    for invalid_utf8 in (b'\x80', b'\xc0\x80', b'\xc2', b'\xe0\x80\x80', b'\xed\xa0\x80',
                         b'\xed\xbf\xbf', b'\xf0\x8f\xbf\xbf', b'\xf4\x90\x80\x80', b'\xff'):
        bad_starts.append(start(invalid_utf8))
    for index, invalid in enumerate(bad_starts):
        rejected(invalid, b'\xa5' * 512, b'\x5a' * 2000, f'start-invalid-{index}')
    for sample in (b'{"a":1,"a":2}', '  not JSON 雪  '.encode('utf-8')):
        row, out, work, last = drive(sample, 'protocol-' + str(len(sample)), force_growth=True, adversarial=True)
        assert row['final_kind'] == 0
        controls.append(row)
        # A completed owner's sequence continues across the next admitted start.
        prior = U(work, 16)
        reused, out2, work2, _ = drive(b'null', 'reuse-' + str(len(sample)), previous=(out, work))
        assert reused['final_kind'] == 0 and reused['sequences'][0] > prior
        controls.append(reused)
        rejected(last, out2, work2, 'stale-prior-transaction-' + str(len(sample)))

    for label, raw, depth, parse_budget, dump_budget, expected_selectors in [
            ('classifier-resource-unknown', b'[[[0]]]', 2, 128, 128, [1]),
            ('value-parser-resource-unknown', b'[[0]]', 64, 1, 128, [1, 3, 4]),
            ('value-encoder-resource-unknown', b'[[0]]', 64, 128, 1, [1, 3, 4])]:
        row, output, workspace, _ = drive(raw, label, depth=depth, parse=parse_budget, dump=dump_budget)
        assert row['final_kind'] == 6 and row['selectors'] == expected_selectors
        assert row['terminal_reason'] == 0
        assert not row['original_value_compared']
        controls.append(row)

    # Exact growth records are private transport plans, never a Python fallback.
    _, pending_output, pending_work = execute('actor', start(b'0'), 'growth-start', b'\xa5' * 512,
                                              b'\x5a' * 812, domain='private_growth', expected_code=64)
    sequence, selector, capacity, workspace_size = struct.unpack_from('<4Q', pending_output, 16)
    original_child_input = pending_output[64:64 + U(pending_output, 56)]
    assert selector == 1
    for kind, prior_size in [(1, workspace_size), (2, capacity)]:
        bad_growth = deliver(sequence, GROW, b'HGRWS002' + Q(kind, prior_size, 0))
        rejected(bad_growth, pending_output, pending_work, 'nonprogress-growth-' + str(kind))
        growth = deliver(sequence, GROW, b'HGRWS002' + Q(kind, prior_size + 17, 0))
        _, out, work = execute('actor', growth, 'progress-growth-' + str(kind), pending_output, pending_work,
                                domain='private_growth', expected_code=64)
        assert U(out, 8) == 2 and U(out, 16) == sequence + 1 and U(out, 24) == selector
        assert out[64:64 + U(out, 56)] == original_child_input
        assert U(out, 40 if kind == 1 else 32) == prior_size + 17
        _, replayed, replayed_work = execute('actor', growth, 'duplicate-growth-' + str(kind), out, work,
                                             domain='private_exact_duplicate', expected_code=64)
        assert replayed == out and replayed_work == work
        controls.append({'label': 'progress-growth-' + str(kind), 'requested_exact_capacity': prior_size + 17,
                         'same_child_input': True, 'new_sequence': sequence + 1, 'duplicate_replays_exact_request': True})
    for returned, publication in [(INVALID, b''), (SHORT, b''), (WORKSPACE_SHORT, b''),
                                   (GROW, b'HGRWS002' + Q(3, 0, 0))]:
        req = deliver(sequence, returned, publication)
        _, out, work = execute('actor', req, 'child-unclassified-' + str(returned), pending_output, pending_work,
                                domain='private_child_failure', expected_code=64)
        assert U(out, 8) == 6 and U(out, 48) == returned and U(out, 56) == len(publication)
        assert out[64:64 + len(publication)] == publication
        assert U(work, 8) == 99 and U(work, 24) == 0
        controls.append({'label': 'child-unclassified-' + str(returned), 'no_text_fallback': True})
    for label, damaged in [('short-header', pending_work[:511]),
                           ('wrong-magic', b'BADMAGIC' + pending_work[8:]),
                           ('wrong-region', altered(pending_work, 136, 0)),
                           ('wrong-phase', altered(pending_work, 8, 6)),
                           ('wrong-sequence-owner', altered(pending_work, 24, sequence + 1))]:
        rejected(deliver(sequence, INVALID, b''), pending_output, damaged, 'work-' + label)
    _, out, work = execute('actor', deliver(sequence, INVALID, b''), 'work-one-short', pending_output,
                            pending_work[:U(pending_work, 56) - 1], domain='private_growth', expected_code=64)
    assert U(out, 8) == 4 and U(out, 32) == U(pending_work, 56)
    assert work == pending_work[:U(pending_work, 56) - 1]
    controls.append({'label': 'work-one-short', 'whole_workspace_unchanged': True})

    # A large well-framed synthetic child publication covers exact reply-owner growth.
    # It is not attributed to the original input or the native Value producer.
    _, out, work, _ = drive(b'0', 'reply-growth-preparation', pause_before_value=True)
    synthetic_payload = b'"' + b'x' * 300 + b'"'
    synthetic = b'HPYJSR01' + Q(1, 5, 1, 0, len(synthetic_payload), 2, len(synthetic_payload)) + synthetic_payload
    req = deliver(U(out, 16), len(synthetic), synthetic)
    old_work = work
    _, out, work = execute('actor', req, 'reply-growth-work', out, work, domain='private_synthetic_reply', expected_code=64)
    assert U(out, 8) == 4 and work == old_work and U(out, 32) == U(work, 152) + len(synthetic)
    work += b'\x5a' * (U(out, 32) - len(work))
    _, out, work = execute('actor', req, 'reply-growth-output', out, work, domain='private_synthetic_reply', expected_code=64)
    assert U(out, 8) == 5 and U(out, 32) == 64 + len(synthetic) and U(work, 24) == 0
    out += b'\xa5' * (U(out, 32) - len(out))
    _, out, work = execute('actor', req, 'reply-growth-complete', out, work, domain='private_synthetic_reply', expected_code=64)
    assert U(out, 8) == 0 and out[64:64 + len(synthetic)] == synthetic
    controls.append({'label': 'reply-growth', 'synthetic_publication_not_original_equivalence': True,
                     'complete_payload_preserved': True, 'capacity_required': len(work)})
    exhausted = altered(altered(work, 16, MAXIMUM - 1), 32, MAXIMUM - 1)
    rejected(start(b'0'), out, exhausted, 'sequence-exhausted-start')

    # The last available sequence may finish a chain. A transition requiring another
    # sequence must close as unclassified, preserving the accepted child publication.
    completed_output, completed_work = out, work
    for label, sample, previous_counter, selectors, final_kind in [
            ('accepted-first', b'0', MAXIMUM - 2, [1], 6),
            ('fallback-first', b'not-json', MAXIMUM - 2, [1], 6),
            ('accepted-wire', b'0', MAXIMUM - 3, [1, 3], 6),
            ('fallback-text', b'not-json', MAXIMUM - 3, [1, 2], 6),
            ('fallback-wire', b'not-json', MAXIMUM - 4, [1, 2, 3], 6),
            ('accepted-last-completes', b'0', MAXIMUM - 4, [1, 3, 4], 0),
            ('fallback-last-completes', b'not-json', MAXIMUM - 5, [1, 2, 3, 4], 0)]:
        seed = altered(altered(completed_work, 16, previous_counter), 32, previous_counter)
        row, ended_output, ended_work, final_request = drive(sample, 'sequence-' + label,
            previous=(completed_output, seed), force_growth=label.endswith('-first'))
        assert row['selectors'] == selectors and row['final_kind'] == final_kind
        assert row['terminal_reason'] == (1 if final_kind == 6 else 0)
        assert U(ended_work, 16) == MAXIMUM - 1 and U(ended_work, 24) == 0
        assert U(ended_work, 8) == 99
        assert ended_output[64:64 + U(ended_output, 56)] == final_request[96:]
        _, replayed, replayed_work = execute('actor', final_request, 'sequence-replay-' + label,
            ended_output, ended_work, domain='private_sequence_exhaustion', expected_code=64)
        assert replayed == ended_output and replayed_work == ended_work
        rejected(start(b'0'), ended_output, ended_work, 'sequence-refuse-next-start-' + label)
        row['complete_last_child_publication_preserved'] = True
        controls.append(row)
    seed = altered(altered(completed_work, 16, MAXIMUM - 2), 32, MAXIMUM - 2)
    _, pending_output, pending_work = execute('actor', start(b'0'), 'sequence-growth-start', completed_output,
        seed, domain='private_sequence_exhaustion', expected_code=64)
    assert U(pending_output, 16) == MAXIMUM - 1 and U(pending_output, 8) == 2
    for kind, prior_size in [(1, U(pending_output, 40)), (2, U(pending_output, 32))]:
        payload = b'HGRWS002' + Q(kind, prior_size + 17, 0)
        request = deliver(MAXIMUM - 1, GROW, payload)
        _, final_output, final_work = execute('actor', request, 'sequence-growth-terminal-' + str(kind),
            pending_output, pending_work, domain='private_sequence_exhaustion', expected_code=64)
        assert U(final_output, 8) == 6 and U(final_output, 32) == 1 and U(final_output, 48) == GROW
        assert final_output[64:96] == payload and U(final_work, 8) == 99 and U(final_work, 24) == 0
        _, replayed, replayed_work = execute('actor', request, 'sequence-growth-replay-' + str(kind),
            final_output, final_work, domain='private_sequence_exhaustion', expected_code=64)
        assert replayed == final_output and replayed_work == final_work
        controls.append({'label': 'sequence-growth-' + str(kind), 'terminal_reason': 1,
                         'complete_growth_publication_preserved': True, 'duplicate_exact': True})

    for index, (item, result) in enumerate(zip(cases, reference)):
        row, _, _, _ = drive(item['text'].encode('utf-8'), f'original-{index}', expected=expected_value(result))
        assert row['selectors'] == ([1, 3, 4] if result['accepted'] else [1, 2, 3, 4])
        row.update(original_label=item['label'], original_accepted=result['accepted'],
                   original_sorted_ascii_json_type_truth_exact=True)
        chains.append(row)

    refusals = []
    for script in (Path(__file__), HERE / 'build.py', args.oracle):
        for mode in ('-O', '-OO', 'environment-1', 'environment-2'):
            env = dict(os.environ)
            env.pop('PYTHONOPTIMIZE', None)
            flags = [mode] if mode.startswith('-') else []
            if not flags:
                env['PYTHONOPTIMIZE'] = mode[-1]
            absent = args.output / ('unwritten-' + script.stem + '-' + mode)
            result = subprocess.run([sys.executable, *flags, '-B', str(script), '--output', str(absent)],
                                    env=env, capture_output=True, timeout=10)
            assert result.returncode != 0 and not result.stdout and not absent.exists()
            assert result.stderr == b'optimized Python disables required development checks\n'
            refusals.append({'script': str(script), 'mode': mode, 'returncode': result.returncode,
                             'stderr': identity(result.stderr), 'requested_output_absent': True})
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-python-value-actor.native-original-equivalence.v1', 'status': 'PASS',
              'native_calls': len(observations), 'native_vm_full_buffer_comparisons': len(observations),
              'native_calls_by_member': {name: sum(row['member'] == name for row in observations) for name in members},
              'native_actor_original_chains': len(chains), 'corpus_cases_total': 448, 'requested_max_cases': args.max_cases,
              'original_accepted': sum(row['accepted'] for row in reference),
              'original_fallback': sum(not row['accepted'] for row in reference),
              'source_unchanged_all_calls': True, 'complete_native_output_and_workspace_compared': True,
              'original_sorted_ascii_json_type_truth_exact': True, 'data_dependent_child_selection_in_hia': True,
              'child_request_frames_constructed_in_hia': True, 'fixed_child_names_and_images': True,
              'active_sequence_exhaustion_closes_as_unclassified': True,
              'final_available_sequence_can_complete_value': True,
              'python_test_transport_driver_retained': True, 'python_json_semantics_on_native_dispatch_path': False,
              'buffer_state_restored_byte_exact': True, 'same_physical_native_buffers_claimed': False,
              'child_reply_authentication_implemented': False, 'trusted_child_delivery_contract': True,
              'private_synthetic_cases_claim_original_equivalence': False,
              'fixed_original_integer_digit_limit': 4300, 'normal_classifier_budget': 64,
              'normal_native_parse_and_dump_budget': 128, 'original_resource_exception_policy_qualified': False,
              'independent_vm_step_limit': 64000000, 'native_observer_cpu_limit_seconds': 10,
              'compiler_development_only': True, 'historical_qualification_transferred': False,
              'public_route_registered': False, 'installed_qualified': False, 'production_activated': False,
              'actual_network_collection_commands_executed': False, 'actual_ssh_collection_executed': False,
              'native_remote_collection_qualified': False, 'whole_runtime_replaced': False,
              'old_stack_removal_qualified': False, 'complete_transitive_dependency_seal': False,
              'in_memory_module_byte_identity_claimed': False, 'original_profile': reference[0]['profile'],
              'members': {name: {key: member[key] for key in ('source_identity', 'image_identity')} for name, member in members.items()},
              'captured_files': {str(path): identity(raw) for path, raw in captured.items()},
              'original_requests': identity(request_bytes), 'original_stdout': identity(original.stdout),
              'optimized_entry_refusals': refusals, 'controls': controls, 'chains': chains, 'observations': observations}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'native_calls_by_member',
                                                 'native_actor_original_chains', 'original_accepted', 'original_fallback')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
