"""Source/capture refusal controls; these do not execute or qualify native health."""
from pathlib import Path
import base64
import copy
import gzip
import hashlib
import importlib.util
import json
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


OBSERVER = module('health_sources_observer_v1', ROOT / 'scripts/qualify_hia_combined259_health_v1.py')
AUTHOR = module('health_sources_author_v1', ROOT / 'authoring/runtime_combined259_health_v1/author.py')


class HealthSources(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture_raw = (ROOT / OBSERVER.CAPTURES).read_bytes()
        cls.capture = json.loads(cls.capture_raw)
        cls.originals = OBSERVER.captures(cls.capture_raw)

    def reject_capture(self, change):
        value = copy.deepcopy(self.capture)
        change(value)
        with self.assertRaises((ValueError, KeyError, TypeError)):
            OBSERVER.captures(json.dumps(value).encode())

    def good_result(self, transport):
        controlled = transport == 'controlled'
        rows = [dict(name=name, passed=True) for name in OBSERVER.expected_cases(transport)]
        if controlled:
            row = next(row for row in rows if row['name'] == 'all1029-original-parameter-captures')
            answers = [json.loads(line) for line in
                       self.originals['qualification/params/reference.stdout.jsonl'].splitlines()]
            accepted = sum(bool(row['ok']) for row in answers)
            row.update(actual_public_requests=1029, ssh_attempts=0, typed_refusals=1029 - accepted,
                       accepted_then_unknown_host=accepted)
        return dict(schema='hepta.runtime.combined259.public-host-health.business.v2', status='PASS',
                    transport=transport, actual_default_public_entrypoint=True, original_full_runtime_rerun=False,
                    whole_runtime_replaced=False, old_path_removed=False,
                    original_captures={n: p[1] for n, p in OBSERVER.EXPECTED.items()}, cases=rows,
                    controlled_public_qualified=controlled, actual_openssh_qualified=not controlled,
                    public_route_qualified=not controlled, actual_public_processes=3 if controlled else 1,
                    actual_ssh_attempts=15 if controlled else 3)

    def test_01_all_four_full_original_bytes(self):
        self.assertEqual(set(self.originals), set(OBSERVER.EXPECTED))
        for name, raw in self.originals.items():
            count, digest = OBSERVER.EXPECTED[name]
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), (count, digest))
        self.assertEqual(len(self.originals['qualification/params/reference.stdin.jsonl'].splitlines()), 1029)
        self.assertEqual(len(self.originals['qualification/value/reference.stdin.jsonl'].splitlines()), 3064)

    def test_02_missing_capture_refused(self):
        self.reject_capture(lambda value: value['files'].pop())

    def test_03_duplicate_capture_refused(self):
        self.reject_capture(lambda value: value['files'].__setitem__(1, copy.deepcopy(value['files'][0])))

    def test_04_reordered_capture_domain_refused(self):
        self.reject_capture(lambda value: value['files'].reverse())

    def test_05_declared_original_identity_refused(self):
        self.reject_capture(lambda value: value['files'][0].__setitem__('sha256', '0' * 64))

    def test_06_compressed_corruption_refused(self):
        self.reject_capture(lambda value: value['files'][0].__setitem__(
            'gzip_base64', 'A' + value['files'][0]['gzip_base64'][1:]))

    def test_07_rehashed_original_corruption_refused(self):
        def change(value):
            row = value['files'][0]
            original = self.originals[row['name']]
            packed = gzip.compress(b'!' + original[1:], mtime=0)
            row.update(gzip_base64=base64.b64encode(packed).decode(),
                       gzip_bytes=len(packed), gzip_sha256=hashlib.sha256(packed).hexdigest())
        self.reject_capture(change)

    def test_08_additional_gzip_member_refused(self):
        def change(value):
            row = value['files'][0]
            packed = base64.b64decode(row['gzip_base64']) + gzip.compress(b'', mtime=0)
            row.update(gzip_base64=base64.b64encode(packed).decode(),
                       gzip_bytes=len(packed), gzip_sha256=hashlib.sha256(packed).hexdigest())
        self.reject_capture(change)

    def test_09_truncated_gzip_refused(self):
        def change(value):
            row = value['files'][0]
            packed = base64.b64decode(row['gzip_base64'])[:-1]
            row.update(gzip_base64=base64.b64encode(packed).decode(),
                       gzip_bytes=len(packed), gzip_sha256=hashlib.sha256(packed).hexdigest())
        self.reject_capture(change)

    def test_10_duplicate_authority_key_refused(self):
        raw = self.capture_raw.replace(b'"schema":', b'"schema":"other","schema":', 1)
        with self.assertRaises(ValueError):
            OBSERVER.captures(raw)

    def test_11_whole_original_author_and_job_inverse(self):
        products, report = AUTHOR.produce(ROOT, compare=True)
        self.assertEqual(set(products), {AUTHOR.AUTHOR, AUTHOR.JOB})
        self.assertTrue(report['complete_original_checkout_author_inverse'])
        self.assertTrue(report['complete_original_business_job_inverse'])
        self.assertFalse(report['existing_business_jobs_changed'])
        self.assertFalse(report['native_executed'])
        self.assertEqual(report['new_health_transports'], ['controlled', 'openssh'])

    def test_12_changed_original_workflow_refused(self):
        original = (ROOT / AUTHOR.TEMPLATE).read_bytes()
        with self.assertRaises(ValueError):
            AUTHOR.derive_job(original.replace(b'timeout-minutes: 15', b'timeout-minutes: 16', 1))

    def test_13_changed_original_author_refused(self):
        original = (ROOT / AUTHOR.ORIGINAL).read_bytes()
        with self.assertRaises(ValueError):
            AUTHOR.derive_checkout(original + b'\n')

    def test_14_complete_observation_report_domains(self):
        for transport, count in [('controlled', 18), ('openssh', 5)]:
            result = self.good_result(transport)
            OBSERVER.admit_result(result, transport)
            self.assertEqual(len(result['cases']), count)

    def test_15_missing_case_or_failed_case_refused(self):
        for transport in ['controlled', 'openssh']:
            result = self.good_result(transport)
            result['cases'].pop()
            with self.assertRaises(ValueError):
                OBSERVER.admit_result(result, transport)
            result = self.good_result(transport)
            result['cases'][0]['passed'] = False
            with self.assertRaises(ValueError):
                OBSERVER.admit_result(result, transport)

    def test_16_changed_health_scope_refused(self):
        for key in ['whole_runtime_replaced', 'old_path_removed', 'original_full_runtime_rerun',
                    'actual_openssh_qualified', 'public_route_qualified']:
            result = self.good_result('controlled')
            result[key] = True
            with self.assertRaises(ValueError):
                OBSERVER.admit_result(result, 'controlled')

    def test_17_incomplete_parameters_or_processes_refused(self):
        result = self.good_result('controlled')
        next(row for row in result['cases'] if row['name'] == 'all1029-original-parameter-captures')[
            'actual_public_requests'] = 1028
        with self.assertRaises(ValueError):
            OBSERVER.admit_result(result, 'controlled')
        for key in ['actual_public_processes', 'actual_ssh_attempts']:
            result = self.good_result('openssh')
            result[key] -= 1
            with self.assertRaises(ValueError):
                OBSERVER.admit_result(result, 'openssh')

    def test_18_redirected_capture_source_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            link = Path(temp) / 'redirected.json'
            link.symlink_to(ROOT / OBSERVER.CAPTURES)
            with self.assertRaises(ValueError):
                OBSERVER.read(link)


if __name__ == '__main__':
    unittest.main(verbosity=2)
