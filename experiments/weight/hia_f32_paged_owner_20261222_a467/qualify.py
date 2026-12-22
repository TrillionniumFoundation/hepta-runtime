# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pinned worker admission plus real full-object scalar/buffer transactions."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import resource
import struct
import subprocess
import sys
import threading
import time

from owner_metadata_v2 import OwnerRejected, wire
from paged_owner import PagedF32Owner
from leased_backend import LeasedBackend
from f32_page import TARGET, SCALAR, PAGE_WORDS, pack, reference, scalar_reference

COMPILER = '329f2fa161091262ae6f24bff91256a66047e4f5'
HERE = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def save(path, value):
    data = value if type(value) is bytes else wire(value) + b'\n'
    with Path(path).open('xb') as f:
        f.write(data)
    return pin(data)


class Worker:
    def __init__(self, root, output, inputs, identities):
        self.root, self.output, self.inputs = root, output, inputs
        self.state = output / 'hia-state'
        self.identities = identities
        self.sequence = 0
        self.profile = sha256(wire({'state_root': str(self.state),
            'artifact_roots': [str(inputs)], 'installation': identities})).hexdigest()

    def call(self, tool, arguments):
        self.sequence += 1
        request = {'schema': 'hia-agent-worker-request-v1', 'tool': tool,
                   'arguments': arguments, 'profile_sha256': self.profile,
                   'catalog_sha256': self.identities['catalog_sha256']}
        request['request_sha256'] = sha256(wire(request)).hexdigest()
        prefix = self.output / ('worker-%04d' % self.sequence)
        save(prefix.with_suffix('.request.json'), request)
        command = [sys.executable, '-B', '-E', '-s', '-m', 'hepta.hia_agent_worker',
            '--state-root', str(self.state), '--artifact-root', str(self.inputs), '--request-json-stdin']
        for name in ('worker', 'backend', 'catalog'):
            command += ['--expected-'+name+'-sha256', self.identities[name+'_sha256']]
        started = time.monotonic_ns()
        p = subprocess.run(command, cwd=self.root, input=wire(request), capture_output=True, timeout=90)
        save(prefix.with_suffix('.stdout.json'), p.stdout)
        save(prefix.with_suffix('.stderr.log'), p.stderr)
        save(prefix.with_suffix('.process.json'), {'returncode': p.returncode,
             'wall_ns': time.monotonic_ns()-started, 'request_sha256': request['request_sha256']})
        require(p.returncode == 0, 'worker failed: '+p.stderr.decode(errors='replace')[:2000])
        result = json.loads(p.stdout)
        require(result.get('schema') == 'hia-agent-worker-report-v1' and result.get('complete') is True,
                'incomplete worker report')
        for field in ('tool', 'request_sha256', 'profile_sha256', 'catalog_sha256'):
            require(result.get(field) == request[field], 'worker correlation changed: '+field)
        for field in ('worker_sha256', 'backend_sha256', 'catalog_sha256'):
            require(result.get(field) == self.identities[field], 'worker identity changed: '+field)
        return result['response']


def buffer_cases():
    words = [0x3d000000 | ((i*2654435761) & 0x007fffff) for i in range(PAGE_WORDS)]
    words[:7] = [0, 0x80000000, 1, 0x007fffff, 0x00800000, 0x7f7fffff, 0xff7fffff]
    edits = [[i, x, x ^ 1] for i, x in enumerate(words)]
    tests = [('max_page', pack(words, words, edits), 4096),
             ('empty_edits', pack(words[:1], words[:1], []), 4)]
    short = words[:9]
    good = [[0, short[0], 1], [8, short[8], short[8] ^ 1]]
    changed = short[:]; changed[5] ^= 1
    badold = deepcopy(good); badold[-1][1] ^= 1
    nan = deepcopy(good); nan[-1][2] = 0x7fc00001
    inf = short[:]; inf[5] = 0x7f800000
    tests += [('snapshot_mismatch', pack(changed, short, good), 36),
              ('old_mismatch', pack(short, short, badold), 36),
              ('late_nan', pack(short, short, nan), 36),
              ('parent_inf', pack(inf, inf, good), 36),
              ('duplicate', pack(short, short, [good[0], good[0]]), 36),
              ('descending', pack(short, short, good[::-1]), 36),
              ('outside', pack(short, short, [[9, 0, 1]]), 36),
              ('short_header', b'\0'*63, 36),
              ('wrong_magic', b'\0'*8+pack(short, short, good)[8:], 36),
              ('wrong_output_extent', pack(short, short, good), 35),
              ('too_many_words', pack(words+[1], words+[1], []), 4100)]
    return [{'name': name, 'raw': raw, 'extent': extent, 'expected': reference(raw, extent)[0]}
            for name, raw, extent in tests]


def scalar_cases():
    finite = [0, 0x80000000, 1, 0x007fffff, 0x00800000, 0x7f7fffff, 0xff7fffff, 0x3f800000]
    cases = [[x, x, x ^ 1] for x in finite]
    cases += [[0, 1, 2], [1, 0, 2], [0, 0x7f800000, 2], [0x7fc00001, 0x7fc00001, 0],
              [0, 0, 0x7f800000], [0, 0, 0xff800000], [0, 0, 0x7fc00001],
              [1, 0x7f800000, 0xff800000]]
    return cases


def build(worker, root, mode):
    from tools.hia_agent_native_qualification import Session, ToolClient, json_bytes
    class BoundedPathSession(Session):
        def artifact(self, content):
            text = content if type(content) is str else json_bytes(content).decode('utf-8')
            raw = text.encode('utf-8')
            if len(raw) <= 32768:
                return super().artifact(content)
            require(len(raw) <= 1048576, 'frozen qualification artifact exceeds its path-capture budget')
            path = worker.inputs / (sha256(raw).hexdigest()+'.json')
            if path.exists():
                require(path.read_bytes() == raw, 'immutable input path changed')
            else:
                save(path, raw)
            return self.client.result('hia_artifact', self.arguments(context=False,
                artifact_profile=self.profiles['artifact'], source={'kind': 'path',
                    'path': str(path), 'expected_sha256': sha256(raw).hexdigest(),
                    'max_bytes': 1048576}))['artifact']
    session = BoundedPathSession(ToolClient(worker.call), prefix='f32-pages-a467-'+mode)
    if mode == 'buffer':
        fixture = buffer_cases()
        workload = {'schema': 'hepta.hia.agent.workload.v2',
            'foreign_buffer_exports': [{'function': TARGET, 'max_buffer_bytes': 24640}],
            'cases': [{'function': TARGET, 'arguments': [{'bytes_hex': c['raw'].hex()},
                {'byte_length': c['extent'], 'fill_byte': 165}],
                'expected': {'status': 'returned', 'values': [c['expected']]}} for c in fixture],
            'warmup_iterations': 0, 'repetitions': 1}
        source, format = (HERE/'f32_page.hepta').read_text(), 'hia-asm.v1'
    else:
        fixture = scalar_cases()
        workload = {'schema': 'hepta.hia.agent.workload.v1',
            'cases': [{'function': SCALAR, 'arguments': c,
                       'expected': {'status': 'returned', 'values': [scalar_reference(*c)]}} for c in fixture],
            'warmup_iterations': 0, 'repetitions': 1}
        source, format = json.loads((HERE/'f32_scalar.core.json').read_text()), 'core-json'
    session.freeze(workload, budget={"max_total_wall_ms": 120000})
    baseline = session.import_program(source, format=format)
    candidate = session.import_program(source, format=format)
    verified = session.verify(candidate)
    baseline_build = session.emit(baseline)
    built = session.emit(candidate, receipts=[verified['verification_receipt']])
    encoding = session.encoding(candidate, built)
    require(encoding['checks'][0]['status'] == 'proved', 'encoding was not proved')
    receipts = [verified['verification_receipt'], encoding['verification_receipt']]
    evaluated = session.evaluate(baseline_build, built, receipts=receipts)
    require(evaluated['outcome'] == 'unchanged' and evaluated['planned_workload_complete'],
            'fixed native/VM workload failed')
    slot = 'wsp-f32-pages/20261222-a467/'+mode
    adopted = session.client.result('hia_adopt', session.arguments(target_slot=slot,
        expected_current={'generation': '0', 'epoch': '0'},
        candidate_artifact=built['native_artifact'], evaluation_receipt=evaluated['evaluation_receipt'],
        verification_receipts=receipts))
    return session, slot, adopted, {'mode': mode, 'fixture_count': len(fixture),
        'evaluation': evaluated, 'native_artifact': built['native_artifact'],
        'verification_receipts': receipts, 'baseline_build': baseline_build}


def synthetic():
    base = [0x3d000000 | ((i*2654435761) & 0x007fffff) for i in range(768*768)]
    parent = base[:]
    for i in range(3070):
        parent[i] ^= 1
    target = base[:]
    for i in range(len(base)-3072, len(base)):
        target[i] ^= 2
    edits = [[i, a, b] for i, (a, b) in enumerate(zip(parent, target)) if a != b]
    require(len(edits) == 3070+3072, 'synthetic support count changed')
    return struct.pack('<%dI' % len(base), *parent), struct.pack('<%dI' % len(base), *target), edits


def expected_error(call, code):
    try:
        call()
    except OwnerRejected as exc:
        require(exc.code == code, 'unexpected rejection: '+exc.code)
        return exc.code
    raise AssertionError('missing rejection '+code)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pocket-snapshot', type=Path)
    args = parser.parse_args()
    root, output = args.compiler.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    inputs = output/'inputs'; inputs.mkdir()
    started, cpu = time.monotonic(), time.process_time()
    sys.path.insert(0, str(root))
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    require(actual == COMPILER, 'compiler source epoch changed')
    identities = installation_manifest()
    sources = {p.name: pin(p.read_bytes()) for p in HERE.iterdir()
               if p.is_file() and p.suffix in ('.py', '.hepta', '.json', '.md')}
    parent, target, edits = synthetic()
    protocol = {'schema': 'hepta.wsp.f32-pages-protocol.v1', 'compiler': COMPILER,
        'installation': identities, 'sources': sources, 'synthetic_parent': pin(parent),
        'synthetic_candidate': pin(target), 'write_set': pin(wire(edits)),
        'words': 768*768, 'old_support_undo': 3070, 'new_support': 3072,
        'page_words': PAGE_WORDS, 'quality_fixture_only': True,
        'actual_new_support_candidate_exists': False, 'new_model_forward_calls': 0,
        'production_changed': False, 'default_hia_entry_replaced': False}
    save(output/'PROTOCOL.json', protocol)
    worker = Worker(root, output, inputs, identities)
    builds, sessions, slots, adopted = {}, {}, {}, {}
    for mode in ('scalar', 'buffer'):
        sessions[mode], slots[mode], adopted[mode], builds[mode] = build(worker, root, mode)
    service = HIAAgentService(worker.state, artifact_roots=(inputs,))
    backend = LeasedBackend(service)
    leases = {mode: service.acquire_slot(slots[mode]) for mode in ('scalar', 'buffer')}
    require(all(x['generation'] == '1' for x in leases.values()), 'lease generation changed')
    quality_calls = [0]
    decision_pins = set()
    def quality(raw):
        quality_calls[0] += 1
        require(sha256(raw).hexdigest() in decision_pins, 'quality fixture is not frozen')
        value = json.loads(raw)
        require(value['schema'] == 'hepta.wsp.mechanism-only-quality-fixture.v1', 'wrong quality fixture')
        return value
    def decision(before, after, accepted):
        raw = wire({'schema': 'hepta.wsp.mechanism-only-quality-fixture.v1',
            'parent_sha256': sha256(before).hexdigest(), 'candidate_sha256': sha256(after).hexdigest(),
            'accepted': accepted, 'evaluation_complete': True,
            'quality_fixture_only': True, 'scientific_quality_claim': False})
        decision_pins.add(sha256(raw).hexdigest())
        return backend.put(raw, 'wsp-mechanism-decision', {})
    def make_owner(label, before, custom=None):
        selected = custom or backend
        owner = PagedF32Owner(output/(label+'.sqlite3'), selected, quality_validator=quality)
        artifact = backend.put(before, 'wsp-f32-parent', {'qualification': label})
        binding = {'dtype': 'f32le', 'shape': [768, 768], 'initial_sha256': artifact['sha256'],
                   'tensor_name': 'synthetic.scorer.1.weight', 'inference_representation': 'synthetic_raw_tensor',
                   'inference_equivalence_attested': False}
        return owner, owner.initialize(artifact, binding)
    reject = decision(parent, target, False)
    accept = decision(parent, target, True)
    transaction_results = []
    all_owners = []
    parent_watch = []
    for mode in ('scalar', 'buffer'):
        owner, initial = make_owner('full-'+mode, parent); all_owners.append(owner)
        def watch(*_):
            current = owner.inspect()
            parent_watch.append(current['artifact']['sha256'])
            require(current['artifact'] == initial['artifact'], 'page prefix escaped active parent')
            require(current['reservation'] is not None, 'page lost full-object reservation')
        backend.page_hook = watch
        start = len(backend.log)
        staged = owner.stage('full-stage', initial, leases[mode], edits,
                             candidate_sha256=pin(target)['sha256'], mode=mode)
        require(staged['status'] == 'staged' and staged['head']['artifact'] == initial['artifact'], 'stage published candidate')
        require(staged['head']['generation'] == 0 and staged['head']['candidate_artifact']['sha256'] == pin(target)['sha256'], 'stage identity')
        before_replay = len(backend.log)
        replay = owner.stage('full-stage', initial, leases[mode], edits,
                             candidate_sha256=pin(target)['sha256'], mode=mode)
        require(replay == staged and len(backend.log) == before_replay, 'stage replay executed')
        rolled = owner.decide('full-reject', staged['head'], reject)
        require(rolled['complete_parent_restored'] and rolled['head']['artifact'] == initial['artifact'], 'full inverse mismatch')
        require(owner.read(rolled['head']['artifact']) == parent, 'full parent bytes differ')
        saved_read, saved_quality = backend.read, owner.quality_validator
        def unavailable(*_): raise RuntimeError('completed replay touched unavailable external dependency')
        backend.read, owner.quality_validator = unavailable, unavailable
        replay2 = owner.decide('full-reject', staged['head'], reject)
        backend.read, owner.quality_validator = saved_read, saved_quality
        require(replay2 == rolled and len(backend.log) == start+12, 'decision replay or page count changed')
        transaction_results.append({'mode': mode, 'pages_forward': len(staged['pages']),
            'pages_inverse': len(rolled['pages']), 'edited_words': len(edits),
            'stage': staged, 'rollback': rolled,
            'native_calls': sum(x['native_calls'] for x in backend.log[start:]),
            'native_subprocess_wall_ns': sum(x['wall_ns'] for x in backend.log[start:]),
            'active_parent_throughout': True})
        backend.page_hook = None
    # New protocol keeps generation unchanged until publication; prove acceptance.
    owner, head = make_owner('accept', parent); all_owners.append(owner)
    st = owner.stage('accept-stage', head, leases['buffer'], edits, candidate_sha256=pin(target)['sha256'], mode='buffer')
    accepted = owner.decide('accept-decision', st['head'], accept)
    require(accepted['head']['generation'] == 1 and owner.read(accepted['head']['artifact']) == target, 'whole candidate publication failed')
    negatives = []
    for mode in ('scalar', 'buffer'):
        owner, head = make_owner('late-'+mode, parent); all_owners.append(owner)
        bad = deepcopy(edits); bad[-1][2] = 0x7fc00001
        oldlog = len(backend.log)
        result = owner.stage('late-nan', head, leases[mode], bad, candidate_sha256=pin(target)['sha256'], mode=mode)
        require(result['status'] == 'rejected' and result['code'] == 'E_WSP_NATIVE_REJECTED', 'late nonfinite accepted')
        require(owner.inspect() == head and len(backend.log)-oldlog == 6, 'late failure published a prefix')
        negatives.append({'check': 'late_page_nan', 'mode': mode, 'completed_page_calls': 6, 'parent_unchanged': True})
    owner, head = make_owner('negative-metadata', parent); all_owners.append(owner)
    for label, change, digest in [('duplicate', [edits[0], edits[0]], pin(target)['sha256']),
                                  ('outside', [[768*768, 0, 1]], pin(target)['sha256']),
                                  ('wrong_candidate_sha', edits, '0'*64)]:
        oldlog = len(backend.log)
        result = owner.stage(label, head, leases['buffer'], change, candidate_sha256=digest, mode='buffer')
        require(result['status'] == 'rejected' and owner.inspect() == head, 'metadata negative changed owner')
        negatives.append({'check': label, 'code': result['code'], 'native_page_calls': len(backend.log)-oldlog})
    for label, changed in [('bool_generation', {**head, 'generation': False}),
                           ('float_generation', {**head, 'generation': 0.0}),
                           ('wrong_parent', {**head, 'artifact': {**head['artifact'], 'sha256': '0'*64}})]:
        oldlog = len(backend.log)
        code = expected_error(lambda: owner.stage(label, changed, leases['buffer'], edits,
            candidate_sha256=pin(target)['sha256'], mode='buffer'), 'E_WSP_STALE')
        require(len(backend.log) == oldlog, 'stale metadata entered native')
        negatives.append({'check': label, 'code': code, 'native_page_calls': 0})
    # Full-object race uses separate service/SQLite connections in each thread.
    race, race_head = make_owner('race', parent); all_owners.append(race)
    barrier = threading.Barrier(2)
    def racer(key):
        local_service = HIAAgentService(worker.state, artifact_roots=(inputs,))
        local_backend = LeasedBackend(local_service)
        local_owner = PagedF32Owner(output/'race.sqlite3', local_backend, quality_validator=quality)
        barrier.wait(timeout=10)
        try:
            result = local_owner.stage(key, race_head, leases['buffer'], edits,
                                       candidate_sha256=pin(target)['sha256'], mode='buffer')
        except OwnerRejected as exc:
            result = {'status': 'rejected', 'code': exc.code}
        finally:
            local_owner.close(); local_service.close()
        return {'key': key, 'result': result, 'log': local_backend.log}
    with ThreadPoolExecutor(max_workers=2) as pool:
        raced = list(pool.map(racer, ['race-a', 'race-b']))
    winners = [x for x in raced if x['result'].get('status') == 'staged']
    losers = [x for x in raced if x['result'].get('status') != 'staged']
    require(len(winners) == len(losers) == 1 and not losers[0]['log'], 'CAS race admitted more than one executor')
    race_rollback = race.decide('race-reject', winners[0]['result']['head'], reject)
    require(race_rollback['complete_parent_restored'], 'race inverse failed')
    # Partial progress becomes durable unknown, never a published prefix or fresh retry.
    unknown, unknown_head = make_owner('unknown', parent); all_owners.append(unknown)
    start = len(backend.log)
    def lose_result(index, *_):
        if index-start == 5:
            raise RuntimeError('injected lost result before sixth page invocation')
    backend.page_hook = lose_result
    try:
        unknown.stage('lost', unknown_head, leases['buffer'], edits,
                      candidate_sha256=pin(target)['sha256'], mode='buffer')
        raise AssertionError('unknown injection did not fire')
    except RuntimeError as exc:
        require('injected lost result' in str(exc), 'wrong unknown failure')
    backend.page_hook = None
    unknown.close(); all_owners.remove(unknown)
    unknown = PagedF32Owner(output/'unknown.sqlite3', backend, quality_validator=quality); all_owners.append(unknown)
    current = unknown.inspect()
    require(current['artifact'] == unknown_head['artifact'] and current['reservation'] == 'lost', 'unknown lost full parent/reservation')
    same = expected_error(lambda: unknown.stage('lost', unknown_head, leases['buffer'], edits,
        candidate_sha256=pin(target)['sha256'], mode='buffer'), 'E_WSP_UNKNOWN')
    fresh = expected_error(lambda: unknown.stage('fresh', current, leases['buffer'], edits,
        candidate_sha256=pin(target)['sha256'], mode='buffer'), 'E_WSP_BUSY')
    require(len(backend.log)-start == 5, 'unknown was replayed')
    negatives.append({'check': 'cold_reopen_partial_unknown', 'completed_native_pages': 5,
                      'same_key': same, 'fresh_key': fresh, 'active_parent_unchanged': True})
    # Roll back future code acquisition while retaining original invocation lease.
    code_rollbacks = {}
    for mode in ('scalar', 'buffer'):
        session = sessions[mode]
        code_rollbacks[mode] = session.client.result('hia_rollback', session.arguments(target_slot=slots[mode],
            expected_current=adopted[mode]['current'], retained_generation='0',
            reason='F32 paged qualification: retained generation must survive slot rollback'))
    pocket = []
    if args.pocket_snapshot:
        snapshot = args.pocket_snapshot.resolve()
        parts = [snapshot/('parent_scorer_1.part%02d.f32le' % i) for i in range(3)]
        actual_parent = b''.join(p.read_bytes() for p in parts)
        base_rows = (snapshot/'base_scorer_1_rows.part00.f32le').read_bytes()
        require(pin(actual_parent) == {'bytes': 2359296, 'sha256': '741ead2a4b64e46c5d08511aee1a7b4ba8e476a97d95b25e8f4352bfdb5ad26b'}, 'actual Pocket parent identity changed')
        require(pin(base_rows) == {'bytes': 12288, 'sha256': 'a2ade4eb770e6b4a653706d6d2ba0a7e22b5979b113547a1d64e660816e15951'}, 'Pocket base-row identity changed')
        actual_base = base_rows + actual_parent[len(base_rows):]
        pw, bw = struct.unpack('<589824I', actual_parent), struct.unpack('<589824I', actual_base)
        actual_edits = [[i, a, b] for i, (a, b) in enumerate(zip(pw, bw)) if a != b]
        require(len(actual_edits) == 3070 and all(x[0] < 3072 for x in actual_edits), 'actual old support extent changed')
        reject_actual = decision(actual_parent, actual_base, False)
        for mode in ('scalar', 'buffer'):
            owner = PagedF32Owner(output/('actual-pocket-'+mode+'.sqlite3'), backend, quality_validator=quality)
            all_owners.append(owner)
            artifact = backend.put(actual_parent, 'wsp-pocket-original-torch-anchor', {'source_parts': [str(p) for p in parts]})
            head = owner.initialize(artifact, {'dtype': 'f32le', 'shape': [768, 768],
                'initial_sha256': artifact['sha256'], 'tensor_name': 'snapshot.parent_scorer_1',
                'source_role': 'original_torch_effective_norm_anchor',
                'inference_representation': 'nested_factor', 'inference_equivalence_attested': False,
                'parent_effective_anchor_sha256': artifact['sha256'],
                'numeric_contract_id': None, 'numeric_contract_sha256': None})
            start = len(backend.log)
            staged = owner.stage('actual-undo', head, leases[mode], actual_edits,
                                 candidate_sha256=pin(actual_base)['sha256'], mode=mode)
            require(staged['status'] == 'staged', 'actual old-word undo failed')
            restored = owner.decide('actual-restore', staged['head'], reject_actual)
            require(restored['complete_parent_restored'] and owner.read(restored['head']['artifact']) == actual_parent,
                    'actual complete parent did not return byte-for-byte')
            pocket.append({'mode': mode, 'parent': pin(actual_parent), 'base': pin(actual_base),
                'edited_words': len(actual_edits), 'pages_forward': len(staged['pages']),
                'pages_inverse': len(restored['pages']), 'stage': staged, 'rollback': restored,
                'native_calls': sum(x['native_calls'] for x in backend.log[start:]),
                'native_subprocess_wall_ns': sum(x['wall_ns'] for x in backend.log[start:]),
                'new_support_candidate': None, 'new_model_forward_calls': 0,
                'inference_equivalence_attested': False})
    for mode in ('scalar', 'buffer'):
        service.release_slot(leases[mode])
        owner, head = make_owner('released-'+mode, parent); all_owners.append(owner)
        oldlog = len(backend.log)
        outcome = owner.stage('released', head, leases[mode], edits, candidate_sha256=pin(target)['sha256'], mode=mode)
        require(outcome['status'] == 'rejected' and outcome['code'] == 'E_HIA_LEASE' and len(backend.log) == oldlog,
                'released lease entered native path')
        negatives.append({'check': 'released_'+mode, 'code': outcome['code'], 'native_page_calls': 0})
    require(installation_manifest() == identities, 'compiler installation changed during qualification')
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    race_calls = sum(x['native_calls'] for r in raced for x in r['log'])
    result = {'schema': 'hepta.wsp.f32-pages-result.v1', 'completed': True,
        'compiler_commit': COMPILER, 'installation': identities, 'sources': sources,
        'kernel_builds': builds, 'worker_processes': worker.sequence,
        'transactions': transaction_results, 'pocket_actual': pocket, 'negative_checks': negatives,
        'atomic_acceptance': {'generation': accepted['head']['generation'], 'candidate_sha256': accepted['head']['artifact']['sha256']},
        'race': {'winners': len(winners), 'loser_native_calls': len(losers[0]['log']), 'winner_page_calls': len(winners[0]['log'])},
        'code_rollbacks': code_rollbacks, 'active_parent_observations': len(parent_watch),
        'owner_native_calls': sum(x['native_calls'] for x in backend.log) + race_calls,
        'owner_native_subprocesses': len(backend.log) + sum(len(x['log']) for x in raced),
        'new_model_forward_calls': 0, 'new_backpropagation_steps': 0, 'scientific_quality_claim': False,
        'live_default_backend_replaced': False, 'self_hosted_controller': False,
        'wall_seconds': time.monotonic()-started, 'parent_cpu_seconds': time.process_time()-cpu,
        'children_user_seconds': usage.ru_utime, 'children_system_seconds': usage.ru_stime,
        'peak_parent_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        'peak_child_rss_kib': usage.ru_maxrss}
    save(output/'NATIVE_INVOCATIONS.private.json', backend.log)
    save(output/'RACE.private.json', raced)
    save(output/'RESULT.json', result)
    for owner in all_owners: owner.close()
    service.close()
    print(wire({k: result[k] for k in ('schema', 'completed', 'worker_processes', 'owner_native_calls',
        'owner_native_subprocesses', 'wall_seconds', 'parent_cpu_seconds', 'children_user_seconds',
        'children_system_seconds', 'new_model_forward_calls', 'scientific_quality_claim')}).decode())


if __name__ == '__main__':
    main()
