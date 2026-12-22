"""Fixed source conversion and expected-byte sealing, without value computation."""
from pathlib import Path
import os
import platform
import struct
import sys
from prep_io import need, unique

ARMS = ('direct_q147', 'direct_belief49', 'direct_joint196', 'pgd20', 'pgd100', 'pgd500', 'pgd2000')
PARENT = 'E6_BASELINE'


def simple_pin(root, value):
    need(type(value['name']) is str and not Path(value['name']).is_absolute() and '..' not in Path(value['name']).parts, 'relative bound member')
    return dict(path=str(Path(root) / value['name']), bytes=value['bytes'], sha256=value['sha256'])


def prepare(io, p):
    need(len(p['compiler']) == 52, 'original complete compiler closure')
    for pin in p['compiler']:
        io.read(pin)
    source = p['sources']
    io.load('hia_builder', source['builder'])
    generator = io.load('fixed_hia_generator', source['generator'])
    reference = io.load('independent_byte_reference', source['reference'])
    fixtures = io.load('fixed_abi_fixtures', source['fixtures'])
    metadata = {k: unique(io.read(pin, 'metadata')) for k, pin in p['metadata'].items()}
    seal, own_index, risk_index = metadata['seal'], metadata['own_index'], metadata['risk_index']
    original_manifest = {x['name']: x for x in metadata['output_manifest']}
    need(len(original_manifest) == len(metadata['output_manifest']), 'unique original output names')
    need(seal['schema'] == 'hepta.fixed-joint-gate-filter-seal.v1' and seal['worlds'] == 177 and seal['states'] == 76984, 'original complete seal')
    need(len(seal['cases']) == len(own_index) == len(risk_index) == 177, 'complete metadata axes')
    for key, alias in (('reward_case_index', 'own_index'), ('risk_case_index', 'risk_index')):
        need(seal['metadata_inputs'][key] == p['metadata'][alias], 'secondary index immutable binding')
    wires = {a: bytearray(struct.pack('<8Q', int.from_bytes(b'HWSPSAF1', 'little'), 1, 76984, 76984, 4, 64, 0, 0)) for a in (*ARMS, PARENT)}
    golds = {a: bytearray() for a in (*ARMS, PARENT)}
    axes = []
    for ordinal, (case, own_ref, risk_ref) in enumerate(zip(seal['cases'], own_index, risk_index)):
        io.budget(); n = case['states']; prefix = 'development_%03d' % ordinal
        need(case['ordinal'] == ordinal and case['group'] == 'development177' and case['output_name'] == prefix and type(n) is int and 0 < n <= 5461, 'fixed case ordinal')
        need(all(case[k] == risk_ref[k] for k in ('ordinal', 'case_id', 'split', 'states')), 'same own risk axis')
        need(own_ref['name'] == prefix + '/OWN_SAFE_INPUTS.json.gz' and risk_ref['output']['name'] == prefix + '_RISK_GATE.json.gz', 'exact case filenames')
        own_pin = simple_pin(p['source_roots']['own'], own_ref)
        risk_pin = simple_pin(p['source_roots']['risk'], risk_ref['output'])
        own, risk = unique(io.expanded(io.read(own_pin))), unique(io.expanded(io.read(risk_pin)))
        need(own['schema'] == 'hepta.reward147.own-parent-sparse-export.v1' and risk['schema'] == 'hepta.common-eta-all-state-risk-action-gate.v1', 'saved mask schema')
        need(all(own[k] == risk[k] == case[k] for k in ('ordinal', 'case_id', 'split', 'states')), 'same complete state identity')
        masks, rows = own['masks'], risk['rows']
        need(type(masks) is list and type(rows) is list and len(masks) == len(rows) == n, 'complete masks')
        action = {}
        need(set(case['source_actions']) == set((*ARMS, PARENT)) and set(case['filtered']) == set(ARMS), 'exact fixed arm set')
        for arm in (*ARMS, PARENT):
            pin = case['source_actions'][arm]
            need(pin['path'] == str(Path(p['source_roots']['actions']) / (prefix + '_' + arm + '_ACTIONS.u8')) and pin['bytes'] == n, 'source action filename and length')
            action[arm] = io.read(pin)
        parent_pin = case['source_actions'][PARENT]
        need(all(own['input_roles']['parent_actions'][k] == risk['sources']['parent'][k] == parent_pin[k] for k in ('bytes', 'sha256')) and risk['sources']['law'] == own_pin, 'parent/mask exact byte binding')
        for arm in ARMS:
            pin = case['filtered'][arm]
            need(pin == original_manifest[pin['name']] and pin['name'] == prefix + '_filtered_' + arm + '_ACTIONS.u8' and pin['bytes'] == n, 'original gold bound by seal and manifest')
            golds[arm].extend(io.read(simple_pin(p['source_roots']['gold'], pin)))
        golds[PARENT].extend(action[PARENT])
        start = io.counts['states']
        for i, (mask, gate) in enumerate(zip(masks, rows)):
            need(type(mask) is list and len(mask) == 6 and all(type(v) is bool for v in mask), 'six original legal bools')
            legal = sum((1 << j) for j, yes in enumerate(mask) if yes)
            safe = gate['joint_safe_bits']; parent = action[PARENT][i]
            need(type(safe) is int and 0 <= safe <= 63 and safe & legal == safe and legal and parent < 6 and safe & (1 << parent), 'legal subset and parent membership')
            for arm in (*ARMS, PARENT):
                old = action[arm][i]
                need(old < 6 and legal & (1 << old), 'old action legal')
                wires[arm].extend((old, parent, legal, safe)); io.counts['wire_records'] += 1
            io.counts['states'] += 1
        axes.append({k: case[k] for k in ('ordinal', 'case_id', 'group', 'split', 'states')} | dict(start=start, stop=io.counts['states'], own=own_pin, risk=risk_pin, source_actions=case['source_actions'], filtered=case['filtered']))
    need(io.counts['states'] == 76984 and io.counts['wire_records'] == 615872, 'complete fixed byte axes')
    cases = []
    def seal_case(name, wire, out_bytes, declared_status, gold=None):
        io.budget(); io.counts['reference_calls'] += 1
        status, output = reference.expected(wire, out_bytes)
        need(status == declared_status and (status == 0) == (output is not None), 'reference agrees with frozen status')
        if gold is not None:
            need(status == 0 and output[64:] == bytes(gold), 'exact original saved filtered actions')
        body = b'\xa5' * out_bytes if output is None else output
        ordinal = len(cases)
        wire_pin = io.put('%02d.INPUT.bin' % ordinal, bytes(wire))
        expected_pin = io.put('%02d.EXPECTED.bin' % ordinal, body)
        cases.append(dict(ordinal=ordinal, name=name, input=wire_pin, expected=expected_pin, output_bytes=out_bytes, status=status, kind='actual' if gold is not None else 'synthetic'))
    for arm in (*ARMS, PARENT):
        seal_case('actual_' + arm, bytes(wires[arm]), 77048, 0, golds[arm])
    fixed = fixtures.fixed_cases(); io.counts['fixtures_generated'] = len(fixed)
    need(len(fixed) == 32, 'exact frozen fixture count')
    for case in fixed:
        seal_case(case['name'], case['wire'], case['output_bytes'], case['declared_status'])
    io.counts['generator_calls'] += 1
    text = generator.source_text().encode()
    need(text.startswith(b'hia-asm.v1 hepta.hia.program.v9 ') and len(text) < 65536, 'bounded source only')
    io.obj('AXIS_AND_ORIGINAL_PINS.json', axes)
    io.obj('CASES_FROZEN.json', cases)
    generated = io.put('joint_safe_filter.hia', text)
    host = dict(host='rog', python=dict(path=str(Path(sys.executable).resolve()), version=platform.python_version()), linker=io.observe_linker(), machine=platform.machine(), byteorder=sys.byteorder, page_bytes=os.sysconf('SC_PAGE_SIZE'), affinity=sorted(os.sched_getaffinity(0)), environment_HIA_keys=sorted(k for k in os.environ if k.startswith('HEPTA_HIA_')))
    need(host['machine'] == 'x86_64' and host['byteorder'] == 'little' and host['page_bytes'] == 4096 and not host['environment_HIA_keys'], 'host ABI and default Python lowering')
    io.obj('HOST_AND_LINKER.json', host)
    need(io.counts['reference_calls'] == 40 and io.counts['generator_calls'] == 1, 'exact source preparation count')
    return dict(generated_hia=generated, cases=40, actual_axes=8, synthetic_cases=32, host=host)
