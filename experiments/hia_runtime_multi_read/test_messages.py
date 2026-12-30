"""Offline, deterministic tests for the replay evidence and reference model."""
from argparse import ArgumentParser
from copy import deepcopy
from pathlib import Path
from struct import unpack_from
import json
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from compare import fixed, read
from review import OBSERVED, audit
from samples import MIXED, initial, json_result, utf8_result


class Checks(unittest.TestCase):
    def setUp(self):
        self.rows = deepcopy(records)
        self.events = {r['index']: r['checks'] for r in self.rows}

    def test_complete(self):
        summary = audit(self.rows, sources)
        self.assertEqual(summary['positive_calls_by_index'], {649: 4, 656: 2})
        self.assertEqual(summary['roles'], dict(positive=6, reject=20, dependency=168,
                                                handoff=286, control=2))
        self.assertEqual(summary['distinct_new_sources'], 2)
        self.assertEqual(summary['distinct_new_images'], 2)
        self.assertEqual(summary['incompatible_legacy'], 2)
        self.assertEqual(summary['paired_controls'], 2)

    def test_size_is_bytes(self):
        packet = initial(MIXED, 64)
        self.assertEqual(unpack_from('<Q', packet, 88)[0], len(packet)-96)
        body = json.loads(json_result(MIXED))
        self.assertEqual([r['size'] for r in body['files']], [8, 6])
        self.assertEqual(body['files'][0]['path'], '/数字')
        self.assertEqual(body['files'][1]['text'], 'a"\t\\\0b')

    def test_utf8(self):
        answer = utf8_result(b'A\xff')
        self.assertEqual(unpack_from('<QQQQ', answer, 8), (3, 1, 2, 1))
        self.assertIn(b'position 1: invalid start byte', answer[64:])

    def test_count_dependency_as_new(self):
        self.events[650][1].update(role='positive')
        with self.assertRaises(ValueError):
            audit(self.rows, sources)

    def test_count_paired_as_strict(self):
        next(c for c in self.events[656] if c['role'] == 'control')['role'] = 'positive'
        with self.assertRaises(ValueError):
            audit(self.rows, sources)

    def test_missing_legacy_failure(self):
        c = next(c for c in self.events[655] if c['case'].endswith('legacy'))
        c['result'] = 64
        with self.assertRaises(ValueError):
            audit(self.rows, sources)

    def test_state_lineage(self):
        self.events[649][2]['prior_state'] = self.events[649][0]['state']
        with self.assertRaises(ValueError):
            audit(self.rows, sources)

    def test_order(self):
        self.events[649].reverse()
        with self.assertRaises(ValueError):
            audit(self.rows, sources)

    def test_output(self):
        self.events[652][0]['output'] = self.events[652][0]['prefix']
        with self.assertRaises(ValueError):
            audit(self.rows, sources)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--ledger', type=Path, required=True)
    parser.add_argument('--prior', type=Path, required=True)
    args = parser.parse_args()
    sources = fixed(args.ledger, args.prior)
    records = read(HERE/'events.jsonl', OBSERVED)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    if not unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
