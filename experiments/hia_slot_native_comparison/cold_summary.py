"""Summarize local original tests. Never deploy helpers or retain private Worker data."""
import hashlib
import json
from pathlib import Path
import re
import sys


def need(value, name):
    if not value:
        raise ValueError(name)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def summary(root):
    import subprocess
    head = subprocess.check_output(['/usr/bin/git', '-C', root / 'source', 'rev-parse', 'HEAD'], text=True).strip()
    need(head == 'b02a624f1e3d387968b826433644f0ba6c47061b', 'Hepta revision')
    cold = load(root / 'cold.json')
    need(cold['status'] == 'COLD_SELFHOST_REPLAY_PASS' and len(cold['checks']) == 11
         and all(v is True for v in cold['checks'].values()) and
         0 < cold['wall_elapsed_ns'] <= 180_000_000_000, 'cold checks')
    need(cold['nested_report_sha256'] == digest(Path(cold['nested_report'])), 'nested report')
    runs = []
    for name in ('slot', 'slot2'):
        path = root / (name + '.err')
        raw = path.read_text()
        passed = re.findall(r'^(test_\w+) \(tests.test_hia_slot_result_native.SlotResultNativeTests\.\w+\) \.\.\. ok$', raw, re.M)
        need(len(set(passed)) == len(passed) == 20 and 'Ran 20 tests in ' in raw and raw.rstrip().endswith('OK'),
             'original test outcomes')
        runs.append({'stderr_sha256': digest(path), 'cases': sorted(passed)})
    need(runs[0]['cases'] == runs[1]['cases'], 'same suite')
    folder = root / 'rerun' / 'SlotResultNativeTests'
    bundle_file = folder / 'helpers.json'
    bundle = load(bundle_file)
    select = load(folder / 'selection.json')
    need(digest(root / 'cold.json') == select['cold_sha256'], 'cold binding')
    need(digest(Path(select['compiler'])) == select['compiler_sha256'] == cold['generation_sha256'][-1],
         'compiler binding')
    for key in ('hosted_journal_fallback_allowed', 'hosted_slot_fallback_allowed',
                'hosted_slot_result_fallback_allowed'):
        need(select[key] is False, key)
    selectors = {row['selector']: row['manifest_sha256'] for row in bundle['helpers']}
    need(len(bundle['helpers']) == len(selectors) == 3 and set(selectors) == set(select['manifests']), 'owners')
    for row in bundle['helpers']:
        path = Path(row['manifest_path'])
        need(digest(path) == row['manifest_sha256'] == select['manifests'][row['selector']]['sha256'],
             'helper identity')
    workers = [folder / ('worker-result-' + str(i) + '.stdout') for i in range(2)]
    need(workers[0].read_bytes() == workers[1].read_bytes() and
         all(not path.with_suffix('.stderr').read_bytes() for path in workers), 'Worker replay')
    report = load(workers[0])
    need(report['complete'] is True and report['response']['status'] == 'completed'
         and report['tool'] == 'hia_slot_status' and report['native_helpers_sha256'] == digest(bundle_file),
         'Worker binding')
    result = report['response']['result']
    native = result['native_observation']
    need(result['snapshot_is_adoption_authority'] is False and native['execution_authority_granted'] is False
         and native['is_formal_proof'] is False, 'authority')
    need(native['journal']['tool_ordinal'] == 13 and native['slot_ledger']['opcode'] == 2, 'selectors')
    identity = {k: report[k] for k in ('worker_sha256', 'backend_sha256', 'catalog_sha256')}
    return {'schema': 'hepta.runtime.experiment.slot-cold.v1',
            'hepta': 'b02a624f1e3d387968b826433644f0ba6c47061b',
            'installation': identity, 'nested_report_sha256': cold['nested_report_sha256'],
            'cold_elapsed_ns': cold['wall_elapsed_ns'], 'cold_checks': 11,
            'b3_sha256': select['compiler_sha256'], 'original_tests': runs[0]['cases'],
            'suite_stderr_sha256': [r['stderr_sha256'] for r in runs],
            'helper_manifests': selectors, 'worker_report_sha256': digest(workers[0]),
            'identical_worker_reports': 2, 'native_helper_fallback': False,
            'deployed': False, 'adoption_authority': False, 'formal_proof': False}


if __name__ == '__main__':
    print(json.dumps(summary(Path(sys.argv[1])), indent=2, sort_keys=True))
