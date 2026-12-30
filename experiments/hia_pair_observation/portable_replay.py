"""Record the portable profile's original tests without retaining service data."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys


def need(ok, label):
    if not ok:
        raise ValueError(label)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def collect(work):
    src = work / 'source'
    revision = '13127fddfeb53bae9c595f2df8f5b1cc92237fd9'
    sys.path.insert(0, str(src))
    head = subprocess.check_output(['git', '-C', src, 'rev-parse', 'HEAD'], text=True).strip()
    need(head == revision, 'Hepta commit')
    from tools.hia_platform_evidence import source_snapshot
    snapshot, _ = source_snapshot(src, revision)
    cold = read(work / 'cold.json')
    need(cold['status'] == 'COLD_SELFHOST_REPLAY_PASS' and
         len(cold['checks']) == 11 and all(v is True for v in cold['checks'].values())
         and cold['qualification_wall_limit_seconds'] == 180 and
         0 < cold['wall_elapsed_ns'] <= 180_000_000_000, 'cold')
    need(digest(Path(cold['nested_report'])) == cold['nested_report_sha256'], 'cold report')
    build = work / 'build' / 'bin'
    expected = read(src / 'experiments/hia_portable_assembly/result.json')
    actual = read(work / 'check.json')
    need(set(expected) == set(actual), 'report schema')
    for k, v in expected.items():
        if k != 'arm64_emulated':
            need(actual[k] == v, k)
    need(all(digest(build / name) == value for name, value in expected['tools'].items()), 'tool files')
    for a, b in zip(expected['arm64_emulated'], actual['arm64_emulated'], strict=True):
        need(set(a) == set(b) and all(a[k] == b[k] for k in a if k not in ('clang', 'linker')),
             'ARM64 linked text, target or counts')
    folder = work / 'slot-evidence/SlotResultNativeTests'
    selected = read(folder / 'selection.json')
    need(digest(work / 'cold.json') == selected['cold_sha256'], 'cold selection')
    need(all(selected[k] is False for k in ('hosted_journal_fallback_allowed',
             'hosted_slot_fallback_allowed', 'hosted_slot_result_fallback_allowed')), 'fallback')
    reports = [folder / f'worker-result-{i}.stdout' for i in range(2)]
    need(reports[0].read_bytes() == reports[1].read_bytes(), 'Worker replay')
    response = read(reports[0])
    need(response['tool'] == 'hia_slot_status' and response['complete'] is True
         and response['native_helpers_sha256'] == digest(folder / 'helpers.json') and
         response['response']['status'] == 'completed', 'Worker result')
    service = response['response']['result']
    need(service['snapshot_is_adoption_authority'] is False and
         service['native_observation']['execution_authority_granted'] is False, 'read-only')
    tests = {}
    for log, count, suite in [('slot', 20, 'SlotResultNativeTests'),
                              ('ledger', 13, 'SlotLedgerNativeIntegrationTests')]:
        path = work / (log + '.err')
        data = path.read_text()
        cases = re.findall(r'^(test_\w+) \(tests\.\w+\.' + suite + r'\.\w+\) \.\.\. ok$', data, re.M)
        need(len(set(cases)) == len(cases) == count and f'Ran {count} tests in ' in data
             and data.rstrip().endswith('OK'), suite)
        tests[suite] = {'stderr_sha256': digest(path), 'passed': sorted(cases)}
    return {'source': snapshot, 'cold_checks': len(cold['checks']),
            'nested_cold_report_sha256': cold['nested_report_sha256'],
            'cold_elapsed_ns': cold['wall_elapsed_ns'], 'assembly_requests': actual['assembly_requests'],
            'x86_64_native_calls': actual['x86_64_native_calls'],
            'arm64_emulated': actual['arm64_emulated'],
            'all_program_hashes_match': True, 'tests': tests,
            'qualification_sha256': digest(work / 'check.json'),
            'original_worker_reports_equal': True, 'worker_report_sha256': digest(reports[0]),
            'installation': {k: response[k] for k in ['backend_sha256', 'catalog_sha256', 'worker_sha256']},
            'phone_executed': actual['phone_executed'], 'service_deployed': False}


if __name__ == '__main__':
    replay = collect(Path(sys.argv[1]).resolve(strict=True))
    profile = read(Path(__file__).resolve().with_name("portable.json"))
    need(replay['source']['commit'] == profile['hepta_source_sha'] and
         replay['installation'] == profile['default_worker_installation'], 'source and Worker pairing')
    print(json.dumps(replay, indent=2, sort_keys=True))
