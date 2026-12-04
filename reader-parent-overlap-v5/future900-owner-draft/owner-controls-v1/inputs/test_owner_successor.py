"""Data-only controls for the complete admitted Owner source successor.

Copyright (c) 2026 Muvon Un Limited.
No Owner is instantiated and no original reader, native program, or gate runs.
"""
from __future__ import annotations

import ast
from pathlib import Path
import types
import unittest

import owner_successor as s

BASE = Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1/parent-overlap-ab-v5')


def helper(raw, filename):
    module = types.ModuleType('_owner_successor_source_control')
    module.__file__ = filename
    exec(compile(raw, filename, 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def owner(raw, filename):
    tree = ast.parse(raw)
    selected = [node for node in tree.body
                if isinstance(node, ast.ImportFrom) and node.module == '__future__'
                or getattr(node, 'name', None) in ('Owner', 'proc_table', 'require')]
    module = ast.Module(body=selected, type_ignores=[])
    namespace = {'__file__': filename, '__name__': '_actual_owner_control'}
    exec(compile(module, filename, 'exec', dont_inherit=True, optimize=0), namespace)
    return namespace['Owner']


class WholeOwnerSuccessorControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helper_raw = (BASE / 'parallel_reader.py').read_bytes()
        cls.owner_raw = (BASE / 'prepare.py').read_bytes()
        assert s.contract.pin(cls.helper_raw) == s.HELPER_PIN
        assert s.contract.pin(cls.owner_raw)['git_blob'] == '921f73913d8682f033e16c64faf5b6943b3b0c65'

    def test_exact_r8_source_needs_no_identity_edit(self):
        selected, receipt = s.owner_helper_source(self.helper_raw, self.owner_raw,
                                                 s.contract.pin(self.owner_raw))
        self.assertEqual(selected, self.helper_raw)
        self.assertEqual(receipt['changed_identity_constants'], [])
        actual = helper(selected, '/private/control/exact-reader.py')
        binding = actual.original_owner(owner(self.owner_raw, '/private/control/prepare.py'), self.owner_raw)
        self.assertTrue(binding['all_method_code_equal'])
        self.assertEqual(len(binding['class_methods']), 8)

    def test_full_successor_pin_and_shifted_actual_method_positions_are_bound(self):
        shifted = b'# Explicit source-only successor control.\n' + self.owner_raw
        selected, receipt = s.owner_helper_source(self.helper_raw, shifted, s.contract.pin(shifted))
        self.assertEqual(receipt['changed_identity_constants'], ['OWNER_GIT', 'OWNER_BYTES'])
        self.assertEqual(selected.replace(receipt['selected_owner_boundary'].encode(), s.OLD_OWNER, 1),
                         self.helper_raw)
        actual = helper(selected, '/private/control/selected-reader.py')
        binding = actual.original_owner(owner(shifted, '/private/control/successor-prepare.py'), shifted)
        self.assertEqual(binding['source'], s.contract.pin(shifted))
        self.assertTrue(binding['all_method_code_equal'])
        with self.assertRaisesRegex(ValueError, 'method was changed'):
            actual.original_owner(owner(self.owner_raw, '/private/control/successor-prepare.py'), shifted)

    def test_wrong_whole_owner_pin_refuses_before_derivation(self):
        with self.assertRaisesRegex(ValueError, 'complete Owner bytes differ'):
            s.owner_helper_source(self.helper_raw, self.owner_raw,
                                 {**s.contract.pin(self.owner_raw), 'git_blob': 'a' * 40})

    def test_any_original_owner_segment_text_change_refuses(self):
        self.assertEqual(self.owner_raw.count(b'class Owner:\n'), 1)
        changed = self.owner_raw.replace(b'class Owner:\n', b'class Owner:\n    # altered owner text\n', 1)
        with self.assertRaisesRegex(ValueError, 'original Owner source body differs'):
            s.owner_helper_source(self.helper_raw, changed, s.contract.pin(changed))

    def test_actual_method_line_table_or_first_line_mutation_refuses(self):
        selected, _ = s.owner_helper_source(self.helper_raw, self.owner_raw, s.contract.pin(self.owner_raw))
        actual = helper(selected, '/private/control/selected-reader.py')
        original = owner(self.owner_raw, '/private/control/prepare.py')
        prior = original.tick
        original.tick = types.FunctionType(prior.__code__.replace(co_firstlineno=prior.__code__.co_firstlineno + 1),
                                           prior.__globals__, prior.__name__, prior.__defaults__, prior.__closure__)
        with self.assertRaisesRegex(ValueError, 'method was changed'):
            actual.original_owner(original, self.owner_raw)

    def test_reader_implementation_change_refuses_even_with_original_owner(self):
        changed = self.helper_raw.replace(b'MAX_PAIR_BYTES = 128 << 20', b'MAX_PAIR_BYTES = 129 << 20', 1)
        self.assertNotEqual(changed, self.helper_raw)
        with self.assertRaisesRegex(ValueError, 'reader implementation differs'):
            s.owner_helper_source(changed, self.owner_raw, s.contract.pin(self.owner_raw))


if __name__ == '__main__':
    unittest.main(verbosity=2)
