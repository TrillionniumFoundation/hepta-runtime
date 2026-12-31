#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete inverse and physical refusal controls for the named read policy."""
from pathlib import Path
import copy
import json
import os
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
path = Path(__file__).with_name('generate_profile.py')
author = types.ModuleType('_current_g3_serial_profile_author')
author.__file__ = str(path)
exec(compile(path.read_bytes(), str(path), 'exec'), author.__dict__)
ORIGINAL = (ROOT / author.BASE_PROFILE).read_bytes()


class SerialProfileControls(unittest.TestCase):
    def test_complete_fixed_source_inverse_and_only_one_added_field(self):
        current = author.derive(ORIGINAL)
        self.assertEqual(author.restore(current), ORIGINAL)
        value, old = json.loads(current), json.loads(ORIGINAL)
        self.assertEqual(set(value) - set(old), {'evidence_read_workers'})
        self.assertEqual({k: value[k] for k in old}, old)
        self.assertIs(type(value['evidence_read_workers']), int)
        self.assertEqual(value['evidence_read_workers'], 1)

    def test_frozen_source_cannot_be_rebound_with_changed_paths_or_bytes(self):
        for name in ('baseline', 'generations', 'cold', 'compiler', 'source_commit', 'source_tree'):
            with self.subTest(name=name):
                value = json.loads(ORIGINAL)
                value[name] = {'changed': True}
                with self.assertRaisesRegex(ValueError, 'reviewed original'):
                    author.derive(author.encode(value))

    def test_inverse_rejects_each_changed_original_field(self):
        current = json.loads(author.derive(ORIGINAL))
        for name in json.loads(ORIGINAL):
            with self.subTest(name=name):
                value = copy.deepcopy(current)
                value[name] = None
                with self.assertRaisesRegex(ValueError, 'reviewed original'):
                    author.restore(author.encode(value))

    def test_inverse_rejects_missing_extra_and_duplicate_fields(self):
        raw = author.derive(ORIGINAL)
        value = json.loads(raw)
        del value['evidence_read_workers']
        with self.assertRaises(ValueError):
            author.restore(author.encode(value))
        value['evidence_read_workers'] = 1
        value['unknown'] = 0
        with self.assertRaises(ValueError):
            author.restore(author.encode(value))
        duplicate = raw.replace(b'{\n', b'{\n  "evidence_read_workers": 1,\n', 1)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            author.restore(duplicate)

    def test_inverse_rejects_bool_float_and_nonserial_values(self):
        for choice in (True, False, 1.0, 4, 0, 2, -1, '1', None, [], {}):
            with self.subTest(choice=choice):
                value = json.loads(author.derive(ORIGINAL))
                value['evidence_read_workers'] = choice
                with self.assertRaises(ValueError):
                    author.restore(author.encode(value))

    def test_profile_representation_must_retain_complete_bytes(self):
        for raw in (ORIGINAL + b'\n', ORIGINAL.replace(b'  ', b' ', 1)):
            with self.subTest(raw=raw[:12]), self.assertRaises(ValueError):
                author.derive(raw)
        for raw in (author.derive(ORIGINAL) + b'\n', author.derive(ORIGINAL).rstrip()):
            with self.subTest(raw=raw[:12]), self.assertRaises(ValueError):
                author.restore(raw)

    def test_generate_preserves_original_and_rechecks_published_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, raw in ((author.BASE_PROFILE, ORIGINAL), (author.SELF, path.read_bytes())):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            before = author.capture(root / author.BASE_PROFILE)
            report = author.generate(root, True)
            self.assertEqual(author.capture(root / author.BASE_PROFILE), before)
            self.assertEqual(author.generate(root, False), report)
            target = root / author.PROFILE
            target.write_bytes(target.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'named serial profile differs'):
                author.generate(root, True)

    def test_physical_reader_rejects_symlink_and_hardlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / 'original'
            target.write_bytes(ORIGINAL)
            alias = root / 'alias'
            alias.symlink_to(target)
            with self.assertRaises(ValueError):
                author.capture(alias)
            alias.unlink()
            os.link(target, alias)
            with self.assertRaises(ValueError):
                author.capture(target)


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(SerialProfileControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('all named-profile controls must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
