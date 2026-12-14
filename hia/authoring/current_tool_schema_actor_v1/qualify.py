#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the private native schema continuation and its fixed seven data kernels."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
INVALID, SHORT, WORKSPACE_SHORT, MAXIMUM = 0xffffffff, 0xfffffffe, 0xfffffffd, 0xfffeffff
CATALOG = 'ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
ORDER = ('input_io', 'input_control', 'response', 'emit', 'verify_base', 'verify_typed', 'verify_legacy')
TOOLS = ('hia_describe', 'hia_artifact', 'hia_read', 'hia_context', 'hia_inspect', 'hia_candidate',
         'hia_verify', 'hia_emit', 'hia_evaluate', 'hia_adopt', 'hia_rollback')
PINS = {
    'actor_build': (11671, '24b48776085acab08d39401d95b89444219b9cfd8425c781f7ef6d7984ff412a'),
    'children_build': (18414, 'de1b598e972eac3d34efe3cd484e7e12043a0337d355eaa7642c05bbfe1dba38'),
    'core_qualification': (1564536, 'ce997047339ac74051ade4d0832c96590b51ec30c38b527bbcea4b79ae027868'),
    'requests': (3377417, '7247c5dbd7bb8191d3dec61ab65a0972f7bc3869284f4040d07e337292b9e5a5'),
    'original': (1819316, '6381a2c75f2fb4161068b4b51f0a0d2f8fbe4b864ab35573ea38ed57f4f254d4'),
    'original_receipt': (618, 'ea9a5bbccabf1dca17eb4bcfcec1873774d5dbebd6cdb05a050411db35c9c782'),
    'probe': (6809, 'e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'),
}
OBSERVER_PINS = {
    'hepta/hia_agent_assembly.py': (20612, '507f6f2e8f79167bf2cf38254d75753d2e700db34519623620f830afe58ea2ab'),
    'hepta/hia_program_runtime.py': (52550, '639eb998926598a5af1268098667c419591c3b5da983f008d30e6f9c01f226ca'),
    'tests/hia_independent_vm.py': (331, 'f51700bc8bb36f3eaacc1fdb092c19d9db2d498342e8fbd4f73f6b5b416cb3cb'),
}

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def pinned(raw, pair):
    return identity(raw) == {'bytes': pair[0], 'sha256': pair[1]}

def start(role, direction, raw):
    return b'HCSAQ001' + Q(1, role, direction, 0, 0, 0, 0, 0, 0, 0, len(raw)) + raw

def deliver(selector, sequence, code, prefix):
    return b'HCSAQ001' + Q(2, selector, sequence, code, 0, 0, 0, 0, 0, 0, len(prefix)) + prefix

def altered(raw, at, value):
    result = bytearray(raw)
    struct.pack_into('<Q', result, at, value)
    return bytes(result)

def expected_selectors(role, direction):
    if direction == 1:
        return [1 if role <= 5 else 2]
    if role == 7:
        return [5, 6, 7]
    return [4 if role == 8 else 3]

def expected_capacities(raw):
    count, quoted, escaped = 0, False, False
    for unit in raw:
        if quoted:
            if escaped:
                escaped = False
            elif unit == 92:
                escaped = True
            elif unit == 34:
                quoted = False
        else:
            if unit == 34:
                quoted = True
                count += 1
            elif unit not in (32, 9, 10, 13):
                count += 1
        if count >= 262144:
            count = 262144
            break
    bound = min(max(1, count), (len(raw) >> 2) + 1)
    slots = 2
    while slots < bound * 2:
        slots *= 2
    return max(8192, slots * 8), max(131072, 2 * len(raw) + 16384)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'actor_build', 'children_build', 'core_qualification', 'requests',
                 'original', 'original_receipt', 'probe', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    parser.add_argument('--max-cases', type=int, default=0)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    assert 0 <= args.max_cases <= 914
    for name in ('hepta', *PINS):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    captured = {}
    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw, str(path)
        captured[path] = raw
        return raw
    for name, pair in PINS.items():
        assert pinned(read(getattr(args, name)), pair), name
    here = Path(__file__).resolve().parent
    for path in (Path(__file__), here / 'build.py', here / 'actor.pseudo'):
        read(path)
    for name, pair in OBSERVER_PINS.items():
        assert pinned(read(args.hepta / name), pair), name
    actor_build = json.loads(read(args.actor_build))
    children_build = json.loads(read(args.children_build))
    core = json.loads(read(args.core_qualification))
    reference_receipt = json.loads(read(args.original_receipt))
    assert actor_build['status'] == children_build['status'] == 'BUILD_ONLY'
    assert core['status'] == 'PASS' and core['native_calls'] == core['independent_vm_calls'] == 1069
    assert len(core['comparisons']) == 914 and core['original_schema_comparisons'] == 908
    assert core['build'] == identity(read(args.children_build))
    assert reference_receipt['status'] == 'PASS' and reference_receipt['binary_unchanged']
    assert reference_receipt['requests'] == identity(read(args.requests))
    assert reference_receipt['stdout'] == identity(read(args.original))
    assert set(children_build['members']) == set(ORDER)
    for path, pin in actor_build['inputs'].items():
        assert identity(read(Path(path))) == pin, path
    fields = ('source', 'source_identity', 'image', 'image_identity', 'receipt')
    members = dict(children_build['members'], actor={name: actor_build[name] for name in fields})
    assert members['actor']['source_identity'] == {'bytes': 80614, 'sha256': 'a4797cc5e45abe6732ba7fdd63cb23af969c5d28842397032c550959941fcaa0'}
    assert members['actor']['image_identity'] == {'bytes': 119839, 'sha256': 'f5ae75fd2cecff551f1da4f9fe604d7d64f395350b91d15a275b8aef629e22d0'}
    for index, name in enumerate(ORDER, 1):
        binding = actor_build['child_bindings'][name]
        member = members[name]
        assert binding['selector'] == index
        assert binding['source_identity'] == member['source_identity']
        assert binding['image_identity'] == member['image_identity']
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner, _View
    from tests.hia_independent_vm import IndependentMachine
    programs = {}
    for name, member in members.items():
        raw = read(Path(member['source']))
        assert identity(raw) == member['source_identity']
        assert identity(read(Path(member['image']))) == member['image_identity']
        receipt = member['receipt']
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0 and receipt['source_unchanged']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        programs[name] = assemble_program(raw)
    requests = [json.loads(line) for line in read(args.requests).splitlines()]
    originals = [json.loads(line) for line in read(args.original).splitlines()]
    assert len(requests) == len(originals) == 914
    assert [x['label'] for x in requests] == [x['label'] for x in originals]
    if args.max_cases:
        requests, originals = requests[:args.max_cases], originals[:args.max_cases]
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    observations, chains, controls, refusals = [], [], [], []
    started = time.monotonic()
    report = dict(schema='hepta.runtime.current-tool-schema-actor.native-original-equivalence.v1',
        status='RUNNING', failures=[], observations=observations, chains=chains, controls=controls,
        native_observer_attempts=0, independent_vm_attempts=0, native_returned_calls=0,
        optimized_entry_refusals=refusals, original_corpus_total=914, requested_max_cases=args.max_cases,
        original_requests=identity(read(args.requests)), original_stdout=identity(read(args.original)),
        original_receipt=identity(read(args.original_receipt)), original_core_qualification=identity(read(args.core_qualification)),
        members={name: {key: member[key] for key in ('source_identity', 'image_identity')} for name, member in members.items()},
        child_selection_in_hia=True, child_capacities_in_hia=True, verify_conjunction_in_hia=True,
        same_original_json_for_all_children=True, same_physical_native_buffers_claimed=False,
        private_capacity_refusal_is_schema_rejection=False, original_json_deserializer_complete=False,
        original_error_text_qualified=False, trusted_child_delivery_contract=True,
        child_reply_authentication_implemented=False, compiler_development_only=True,
        complete_transitive_dependency_seal=False, in_memory_module_byte_identity_claimed=False,
        historical_qualification_transferred=False, public_route_registered=False, installed_qualified=False,
        production_activated=False, whole_runtime_replaced=False, old_stack_removal_qualified=False,
        os_or_ssh_or_service_operations_executed=False, python_domain_dispatch_on_native_path=False,
        python_fixed_transport_and_reference_retained=True, independent_vm_step_limit=256000000,
        native_observer_cpu_limit_seconds=10, native_observer_output_maximum=1048576,
        native_observer_workspace_maximum=16777216)
    log = (args.output / 'observations.jsonl').open('x')

    def execute(name, raw, label, output, workspace, domain, expected=None, unchanged=False):
        assert len(output) <= 1 << 20 and len(workspace) <= 16 << 20 and len(raw) <= 16 << 20
        folder = args.output / ('call-' + str(len(observations)).zfill(5) + '-' + name)
        folder.mkdir()
        for filename, data in [('input.bin', raw), ('output-initial.bin', output), ('workspace-initial.bin', workspace)]:
            (folder / filename).write_bytes(data)
        owners = [_Owner(1, bytearray(raw)), _Owner(2, bytearray(output)), _Owner(3, bytearray(workspace))]
        machine = IndependentMachine(programs[name], 256000000, 8 << 20, None, 128)
        report['independent_vm_attempts'] += 1
        code = machine.invoke(machine.functions['f0'], [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
        vo, vw = bytes(owners[1].data), bytes(owners[2].data)
        assert bytes(owners[0].data) == raw
        (folder / 'vm-output.bin').write_bytes(vo)
        (folder / 'vm-workspace.bin').write_bytes(vw)
        member = members[name]
        query = dict(format='flat-x86-64-continuation-v1', source=str(folder / 'input.bin'),
            source_sha256=identity(raw)['sha256'], image=member['image'], image_sha256=member['image_identity']['sha256'],
            capacity=len(output), workspace_size=len(workspace), output_initial=str(folder / 'output-initial.bin'),
            output_initial_sha256=identity(output)['sha256'], workspace_initial=str(folder / 'workspace-initial.bin'),
            workspace_initial_sha256=identity(workspace)['sha256'], output=str(folder / 'output.bin'),
            workspace=str(folder / 'workspace.bin'))
        (folder / 'request.json').write_text(json.dumps(query, sort_keys=True, indent=2) + '\n')
        report['native_observer_attempts'] += 1
        run = subprocess.run([sys.executable, '-I', '-B', str(args.probe), str(folder / 'request.json')],
                             capture_output=True, timeout=20)
        (folder / 'stdout').write_bytes(run.stdout)
        (folder / 'stderr').write_bytes(run.stderr)
        assert run.returncode == 0 and not run.stderr, (label, name, run.returncode, run.stderr)
        receipt = json.loads(run.stdout)
        report['native_returned_calls'] += 1
        no, nw = (folder / 'output.bin').read_bytes(), (folder / 'workspace.bin').read_bytes()
        assert receipt['core_u32'] == code and no == vo and nw == vw, (label, name, 'native/VM full buffer difference')
        assert receipt['artifact_sha256'] == member['image_identity']['sha256']
        assert receipt['runner_sha256'] == PINS['probe'][1]
        assert receipt['source_unchanged'] and receipt['explicit_initial_buffers_verified']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        if expected is not None:
            assert code == expected, (label, name, code, expected)
        if name == 'actor' and code == 64:
            assert no[:8] == b'HCSAR001'
            extent = 64 + U(no, 56)
            assert extent <= len(no) and no[extent:] == output[extent:], (label, 'publication tail')
        if unchanged:
            assert no == output and nw == workspace, (label, 'mutation on refusal')
        row = dict(label=label, member=name, comparison_domain=domain, code=code, vm_steps=machine.steps,
            input=identity(raw), initial_output=identity(output), initial_workspace=identity(workspace),
            output=identity(no), workspace=identity(nw), native_receipt=identity(run.stdout),
            native_vm_full_buffers_equal=True, readonly_input_unchanged=True)
        observations.append(row)
        log.write(json.dumps(row, sort_keys=True) + '\n')
        log.flush()
        if len(observations) % 100 == 0:
            print(json.dumps({'native_calls': len(observations), 'last': label}), flush=True)
        return code, no, nw

    def refused(raw, label, output, workspace, expected=INVALID):
        result = execute('actor', raw, label, output, workspace, 'private-protocol-refusal', expected, True)
        controls.append(dict(label=label, expected=expected, full_buffers_unchanged=True))
        return result

    def invocation(frame, workspace, original_raw):
        assert frame[:8] == b'HCSAR001' and U(frame, 8) == 2 and U(frame, 56) == 200
        seq, selector, capacity, work_size = [U(frame, at) for at in (16, 24, 32, 40)]
        assert 1 <= seq <= MAXIMUM and 1 <= selector <= 7 and U(frame, 48) == 0
        assert (capacity, work_size) == expected_capacities(original_raw)
        assert capacity <= 1 << 20 and work_size <= 16 << 20
        offset, size = U(frame, 64), U(frame, 72)
        assert offset == 512 and size == len(original_raw) and offset + size <= len(workspace)
        assert bytes(workspace[offset:offset + size]) == original_raw
        assert U(frame, 96) == 128 and frame[104:128] == bytes(24)
        name = ORDER[selector - 1]
        assert frame[200:232] == bytes.fromhex(members[name]['source_identity']['sha256'])
        assert frame[232:264] == bytes.fromhex(members[name]['image_identity']['sha256'])
        assert frame[136:200] == CATALOG.encode() and 1 <= U(frame, 128) <= 11
        return name, selector, seq, capacity, work_size, bytes(workspace[offset:offset + size])

    def drive(role, direction, raw, label, codes=None, initial_workspace=None, measured=2, actor_capacity=512, native_domain='original-native-chain'):
        domain = native_domain if codes is None else 'synthetic-private-protocol'
        workspace = b'\x5a' * (512 + len(raw) + 37) if initial_workspace is None else initial_workspace
        tail = workspace[512 + len(raw):]
        output = b'\xa5' * actor_capacity
        begin = len(observations)
        code, output, workspace = execute('actor', start(role, direction, raw), label + '-start', output, workspace, domain, 64)
        assert U(output, 8) == 2
        events, selectors, seen_codes, deliveries, prefixes = [], [], [], [], []
        while U(output, 8) == 2:
            name, selector, seq, capacity, work_size, child_raw = invocation(output, workspace, raw)
            assert child_raw == raw and workspace[512 + len(raw):] == tail
            selectors.append(selector)
            events.append(dict(selector=selector, sequence=seq, output_capacity=capacity, workspace_capacity=work_size,
                               input=identity(child_raw)))
            if codes is None:
                child_work = bytearray(b'\x5a' * work_size)
                child_work[:72] = output[128:200]
                returned, child_output, _ = execute(name, child_raw, label + '-child-' + str(selector),
                    b'\xa5' * capacity, bytes(child_work), domain)
                prefix = child_output[:128]
            else:
                assert len(seen_codes) < len(codes)
                returned = codes[len(seen_codes)]
                prefix = bytes((index * 13 + selector * 17) & 255 for index in range(128))
                if direction == 1 and returned == 0:
                    prefix = altered(prefix, 120, measured)
            seen_codes.append(returned)
            prefixes.append(prefix)
            reply = deliver(selector, seq, returned, prefix)
            deliveries.append(reply)
            code, output, workspace = execute('actor', reply, label + '-deliver-' + str(selector),
                                               output, workspace, domain, 64)
            assert workspace[512:512 + len(raw)] == raw and workspace[512 + len(raw):] == tail
            assert len(events) <= 3
        assert U(output, 8) in (0, 1, 6) and U(output, 56) == 288
        assert output[224:352] == prefixes[-1]
        assert U(output, 64) == role and U(output, 72) == direction
        assert U(output, 88) == len(seen_codes) and U(output, 112) == len(raw)
        expected_order = expected_selectors(role, direction)
        assert selectors == expected_order[:len(selectors)]
        assert U(output, 80) == len(expected_order)
        for index, (selector, event, returned) in enumerate(zip(selectors, events, seen_codes)):
            assert U(output, 128 + index * 32) == selector
            assert U(output, 136 + index * 32) == event['sequence']
            assert U(output, 144 + index * 32) == returned
        if all(x in (0, 1) for x in seen_codes):
            assert len(seen_codes) == len(expected_order)
            assert U(output, 8) == (0 if all(x == 0 for x in seen_codes) else 1)
            assert U(output, 32) == 0
        else:
            assert seen_codes[-1] > 1 and U(output, 8) == 6 and U(output, 32) == 1
        item = dict(label=label, calls_begin=begin, calls_end=len(observations), role=role, direction=direction,
                    selectors=selectors, codes=seen_codes, events=events, final_kind=U(output, 8),
                    final_reason=U(output, 32), final_publication=identity(output[:352]),
                    same_original_json_for_all_children=True, synthetic_child_responses=codes is not None)
        return item, output, workspace, deliveries

    try:
        raw = b'{}'
        output = b'\xa5' * 512
        workspace = b'\x5a' * (512 + len(raw) + 37)
        request = start(1, 1, raw)
        for size in (0, 1, 63):
            refused(request, 'short-output-' + str(size), output[:size], workspace, SHORT)
        for size in (64, 263):
            _, out, work = execute('actor', request, 'start-output-growth-' + str(size), output[:size],
                                     workspace, 'private-caller-capacity', 64)
            assert U(out, 8) == 5 and U(out, 32) == 264 and work == workspace
            controls.append(dict(label='start-output-growth-' + str(size), needed=264, workspace_unchanged=True))
        for size in (0, 511, 512, 513):
            _, out, work = execute('actor', request, 'start-workspace-growth-' + str(size), output,
                                     workspace[:size], 'private-caller-capacity', 64)
            assert U(out, 8) == 4 and U(out, 32) == 514 and work == workspace[:size]
            controls.append(dict(label='start-workspace-growth-' + str(size), needed=514, workspace_unchanged=True))
        invalid = [('empty', b''), ('short-header', request[:95]), ('bad-magic', b'BADMAGIC' + request[8:]),
                   ('wrong-size', altered(request, 88, 1)), ('unknown-command', altered(request, 8, 3)),
                   ('zero-role', altered(request, 16, 0)), ('large-role', altered(request, 16, 12)),
                   ('zero-direction', altered(request, 24, 0)), ('large-direction', altered(request, 24, 3)),
                   ('start-return-code', altered(request, 32, 1))]
        invalid.extend(('reserved-' + str(at), altered(request, at, 1)) for at in range(40, 88, 8))
        for label, malformed in invalid:
            refused(malformed, label, output, workspace)

        for role in range(1, 12):
            for direction in (1, 2):
                selectors = expected_selectors(role, direction)
                item, _, _, _ = drive(role, direction, raw, 'fixed-route-' + str(role) + '-' + str(direction),
                                      codes=[0] * len(selectors))
                controls.append(dict(item, check='all fixed role/direction routes and identity publications'))

        seed = None
        for mask in range(8):
            codes = [(mask >> index) & 1 for index in range(3)]
            item, out, work, replies = drive(7, 2, raw, 'verify-and-' + str(mask), codes=codes)
            assert item['selectors'] == [5, 6, 7] and item['codes'] == codes
            assert U(out, 96) == mask and U(out, 8) == (1 if mask else 0)
            controls.append(dict(item, check='three-kernel boolean conjunction'))
            if mask == 0:
                seed = (out, work, replies)
        for code in (2, 0xfffffffc, WORKSPACE_SHORT, SHORT, INVALID):
            for stage in range(3):
                codes = [1] * stage + [code]
                item, out, _, _ = drive(7, 2, raw, 'unknown-' + str(code) + '-stage-' + str(stage), codes=codes)
                assert U(out, 8) == 6 and U(out, 32) == 1 and U(out, 48) == code
                assert U(out, 96) == (1 << stage) - 1
                controls.append(dict(item, check='private return preserved despite earlier schema rejection'))

        _, pending_out, pending_work = execute('actor', start(7, 2, raw), 'replay-start',
            output, workspace, 'private-replay', 64)
        prefix = bytes(range(128))
        first = deliver(5, U(pending_out, 16), 0, prefix)
        refused(start(7, 2, raw), 'start-while-active', pending_out, pending_work)
        for malformed, label in [
            (first[:223], 'short-delivery'), (first + b'x', 'long-delivery'),
            (altered(first, 88, 127), 'bad-delivery-size'), (altered(first, 16, 6), 'wrong-child'),
            (altered(first, 16, 0), 'zero-child'), (altered(first, 16, 8), 'large-child'),
            (altered(first, 24, 0), 'zero-sequence'), (altered(first, 24, MAXIMUM + 1), 'large-sequence'),
            (altered(first, 24, 2), 'future-sequence'), (altered(first, 32, 1 << 32), 'non-u32-child-return'),
            (altered(first, 40, 1), 'delivery-reserved')]:
            refused(malformed, label, pending_out, pending_work)
        for size in (0, 511):
            refused(first, 'delivery-short-workspace-' + str(size), pending_out, pending_work[:size], WORKSPACE_SHORT)
        for size in (512, 513):
            _, out, work = execute('actor', first, 'delivery-view-growth-' + str(size), pending_out,
                pending_work[:size], 'private-caller-capacity', 64)
            assert U(out, 8) == 4 and U(out, 32) == 514 and work == pending_work[:size]
            controls.append(dict(label='delivery-view-growth-' + str(size), needed=514, workspace_unchanged=True))
        for size in (64, 263):
            _, out, work = execute('actor', first, 'before-delivery-output-growth-' + str(size),
                pending_out[:size], pending_work, 'private-caller-capacity', 64)
            assert U(out, 8) == 5 and U(out, 32) == 264 and work == pending_work
            controls.append(dict(label='before-delivery-output-growth-' + str(size), reply_not_committed=True))
        _, second_out, second_work = execute('actor', first, 'accept-first', pending_out, pending_work, 'private-replay', 64)
        _, repeated_out, repeated_work = execute('actor', first, 'repeat-first-pending-second',
            second_out, second_work, 'private-replay', 64)
        assert repeated_out == second_out and repeated_work == second_work
        _, short_replay, short_work = execute('actor', first, 'repeat-first-short-output',
            second_out[:263], second_work, 'private-replay', 64)
        assert U(short_replay, 8) == 5 and U(short_replay, 32) == 264 and short_work == second_work
        refused(first[:-1] + bytes([first[-1] ^ 1]), 'altered-old-reply', second_out, second_work)
        controls.append(dict(label='last-reply-replay-while-next-pending', exact_output_and_workspace=True))
        second = deliver(6, U(second_out, 16), 1, bytes(reversed(range(128))))
        _, third_out, third_work = execute('actor', second, 'accept-second', second_out, second_work, 'private-replay', 64)
        refused(first, 'older-than-last-reply', third_out, third_work)
        last = deliver(7, U(third_out, 16), 0, prefix)
        for size in (64, 351):
            _, out, work = execute('actor', last, 'terminal-output-growth-' + str(size),
                third_out[:size], third_work, 'private-caller-capacity', 64)
            assert U(out, 8) == 5 and U(out, 32) == 352 and work == third_work
            controls.append(dict(label='terminal-output-growth-' + str(size), reply_not_committed=True))
        _, terminal_out, terminal_work = execute('actor', last, 'accept-final', third_out, third_work, 'private-replay', 64)
        assert U(terminal_out, 8) == 1 and U(terminal_out, 96) == 2
        _, replay_out, replay_work = execute('actor', last, 'repeat-final', terminal_out, terminal_work, 'private-replay', 64)
        assert replay_out == terminal_out and replay_work == terminal_work
        _, short_final, short_final_work = execute('actor', last, 'repeat-final-short-output',
            terminal_out[:351], terminal_work, 'private-replay', 64)
        assert U(short_final, 8) == 5 and U(short_final, 32) == 352 and short_final_work == terminal_work
        for at, value in [(16, 6), (24, U(last, 24) - 1), (32, 1)]:
            refused(altered(last, at, value), 'changed-final-' + str(at), terminal_out, terminal_work)
        controls.append(dict(label='terminal-replay-and-growth', full_buffers_stable=True))
        _, restarted_out, restarted_work = execute('actor', start(7, 2, raw), 'next-transaction',
            terminal_out, terminal_work, 'private-replay', 64)
        assert U(restarted_out, 16) > U(terminal_out, 16)
        refused(last, 'previous-transaction-response', restarted_out, restarted_work)
        controls.append(dict(label='reserved-sequences-monotonic-across-starts', previous=U(terminal_out, 16),
                             next=U(restarted_out, 16)))

        def shifted_complete(original_work, highwater):
            result = bytearray(original_work)
            total, completed = U(result, 72), U(result, 40)
            base = highwater - total
            struct.pack_into('<Q', result, 16, highwater)
            struct.pack_into('<Q', result, 24, base)
            struct.pack_into('<Q', result, 96, base + completed)
            for index in range(completed):
                struct.pack_into('<Q', result, 392 + index * 32, base + index + 1)
            return bytes(result)

        seed_out, seed_work, _ = seed
        near = shifted_complete(seed_work, MAXIMUM - 3)
        item, end_out, end_work, end_replies = drive(7, 2, raw, 'reserve-final-three',
            codes=[0, 0, 0], initial_workspace=near)
        assert [x['sequence'] for x in item['events']] == [MAXIMUM - 2, MAXIMUM - 1, MAXIMUM]
        assert U(end_out, 8) == 0 and U(end_out, 120) == MAXIMUM
        controls.append(dict(item, check='legal near-boundary state reserves and completes all final three'))
        refused(start(7, 2, raw), 'reject-insufficient-three-reservation', seed_out,
            shifted_complete(seed_work, MAXIMUM - 2))
        refused(start(1, 1, raw), 'reject-after-final-sequence', end_out, end_work)
        item, single_out, single_work, _ = drive(1, 1, raw, 'reserve-final-single', codes=[0],
            initial_workspace=shifted_complete(seed_work, MAXIMUM - 1))
        assert U(single_out, 16) == U(single_out, 120) == MAXIMUM
        controls.append(dict(item, check='single-child start may reserve final sequence'))
        _, shifted_replay, shifted_work = execute('actor', end_replies[-1], 'replay-final-sequence',
            end_out, end_work, 'private-replay', 64)
        assert shifted_replay == end_out and shifted_work == end_work

        item, _, _, _ = drive(1, 1, raw, 'serialized-size-exact-limit', codes=[0], measured=524288)
        controls.append(dict(item, check='exact canonical serialized bound accepted as child metadata'))
        _, size_out, size_work = execute('actor', request, 'serialized-size-pending',
            output, workspace, 'synthetic-private-protocol', 64)
        excessive = deliver(1, U(size_out, 16), 0, altered(bytes(128), 120, 524289))
        refused(excessive, 'serialized-size-one-over', size_out, size_work)
        corrected = deliver(1, U(size_out, 16), 0, altered(bytes(128), 120, 524288))
        _, corrected_out, _ = execute('actor', corrected, 'serialized-size-recover-after-refusal',
            size_out, size_work, 'synthetic-private-protocol', 64)
        assert U(corrected_out, 8) == 0 and U(corrected_out, 104) == 524288
        controls.append(dict(label='serialized-size-malformed-response-does-not-consume-pending', recovered=True))

        for at, value in [(0, 0), (8, 2), (16, MAXIMUM + 1), (24, MAXIMUM),
                          (32, 0), (40, 3), (48, 0), (56, 0), (64, 8388609), (72, 1),
                          (80, 8193), (88, 1), (96, 1), (120, 128), (128, 1),
                          (136, 1), (144, 1), (152, 1), (160, 1), (384, 1), (480, 1)]:
            refused(first, 'invalid-state-' + str(at), pending_out, altered(pending_work, at, value))

        excessive_raw = b'0' * 262144
        _, capped_out, capped_work = execute('actor', start(1, 1, excessive_raw), 'observer-capacity-undetermined',
            output, workspace, 'private-capacity-policy', 64)
        assert U(capped_out, 8) == 6 and U(capped_out, 32) == 2 and U(capped_out, 56) == 0
        assert (U(capped_out, 40), U(capped_out, 48)) == expected_capacities(excessive_raw)
        assert capped_work == workspace
        controls.append(dict(label='observer-capacity-undetermined', kind=6, reason=2,
            required_output=U(capped_out, 40), required_workspace=U(capped_out, 48),
            schema_rejection_claimed=False, workspace_unchanged=True))

        lexical = [json.dumps([text], ensure_ascii=True, separators=(',', ':')).encode()
                   for text in ('', '"', '\\', '\\"', '\\\\', '\\\\"')]
        lexical += [b'[]', b'[{}]', b'["\\u0022"]', b'[{"\\u0061":"\\u0022"}]']
        for index, value in enumerate(lexical):
            item, out, _, _ = drive(1, 1, value, 'lexical-native-' + str(index),
                                    native_domain='private-native-lexical')
            assert item['codes'] == [1] and U(out, 8) == 1
            controls.append(dict(item, check='valid array reaches fixed object-schema refusal'))

        for entry in (here / 'build.py', here / 'qualify.py', args.probe):
            for index, flags in enumerate((('-O',), ('-OO',), ('-I', '-O'), ('-I', '-OO'))):
                destination = args.output / ('optimized-' + entry.stem + '-' + str(index))
                assert not destination.exists()
                attempt = subprocess.run([sys.executable, '-B', *flags, str(entry), '--output', str(destination)],
                                         capture_output=True, timeout=10)
                assert attempt.returncode != 0 and not attempt.stdout
                assert b'optimized Python disables required' in attempt.stderr
                assert not destination.exists()
                refusals.append(dict(entry=str(entry), entry_identity=identity(read(entry)), flags=list(flags),
                                     returncode=attempt.returncode, stdout=identity(attempt.stdout),
                                     stderr=identity(attempt.stderr), output_absent=True))
        for request_row, original_row in zip(requests, originals):
            assert request_row['label'] == original_row['label']
            role = TOOLS.index(request_row['tool']) + 1
            direction = {'input': 1, 'output': 2}[request_row['direction']]
            raw = request_row['json'].encode()
            item, out, _, _ = drive(role, direction, raw, request_row['label'])
            result = original_row['result']
            strict = request_row['category'] == 'strict-json-guard'
            predicate = not strict and result['phase'] == 'schema'
            if strict:
                assert item['final_kind'] == 6 and item['final_reason'] == 1
                assert item['codes'][-1] >= 0xfffffffc
            elif predicate:
                assert item['final_kind'] in (0, 1), (request_row['label'], 'private error must not be schema rejection')
                assert all(code in (0, 1) for code in item['codes'])
                assert (item['final_kind'] == 0) == result['accepted'], request_row['label']
            else:
                # The fixed corpus has two finite-domain numeric cases that the
                # original parser refuses before its schema stage. Only refusal
                # agrees here; diagnostic phase and full deserializer do not.
                assert result['phase'] == 'deserialize' and not result['accepted']
                assert item['final_kind'] != 0
            if predicate and result['accepted'] and direction == 1:
                assert U(out, 104) == len(result['canonical'].encode()), request_row['label']
            else:
                assert U(out, 104) == 0
            chains.append(dict(item, tool=request_row['tool'], original_direction=request_row['direction'],
                category=request_row['category'], original_accepted=result['accepted'],
                original_phase=result['phase'], original_predicate_compared=predicate,
                strict_json_refusal_only=strict, original_refusal_only=not strict and not predicate,
                serialized_input_bytes=U(out, 104) if predicate and result['accepted'] and direction == 1 else None,
                original_error_text_compared=False, passed=True))
        for path, raw in captured.items():
            assert path.read_bytes() == raw, ('captured input changed', str(path))
        assert len(chains) == len(requests)
        if not args.max_cases:
            assert len(chains) == 914 and sum(x['original_predicate_compared'] for x in chains) == 908
            assert sum(x['strict_json_refusal_only'] for x in chains) == 4
            assert sum(x['original_refusal_only'] for x in chains) == 2
        assert len(refusals) == 12
        assert report['native_observer_attempts'] == report['native_returned_calls'] == report['independent_vm_attempts'] == len(observations)
        report['status'] = 'PASS'
    except Exception as error:
        report['status'] = 'FAIL'
        report['failures'].append(repr(error))
        raise
    finally:
        log.close()
        report['seconds'] = time.monotonic() - started
        report['native_calls'] = report['native_returned_calls']
        report['native_vm_full_buffer_comparisons'] = len(observations)
        report['native_calls_by_member'] = {name: sum(x['member'] == name for x in observations) for name in members}
        report['original_chains'] = len(chains)
        report['original_schema_comparisons'] = sum(x['original_predicate_compared'] for x in chains)
        report['strict_json_refusal_cases'] = sum(x['strict_json_refusal_only'] for x in chains)
        report['original_deserializer_refusal_only_cases'] = sum(x['original_refusal_only'] for x in chains)
        report['captured_files'] = {str(path): identity(raw) for path, raw in captured.items()}
        (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'native_vm_full_buffer_comparisons',
            'original_chains', 'original_schema_comparisons', 'failures', 'seconds')}, sort_keys=True), flush=True)

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
