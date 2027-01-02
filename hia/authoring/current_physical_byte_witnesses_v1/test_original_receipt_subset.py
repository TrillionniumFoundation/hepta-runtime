"""Execute two exact original receipt controls against both complete sources.

This four-case subset does not replace the original 26-method G3 source gate.
"""
import ast
import hashlib
import os
from pathlib import Path
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'physical-contract-main837d/test_public_hia_service_g3.py'


def load(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


raw = SOURCE.read_bytes()
assert hashlib.sha256(raw).hexdigest() == 'e773b8c5fd58f516c5bd28d3f14e79f50c195ebd745fa12edff6146116e470f4'
tree = ast.parse(raw)
names = {'test_receipt_bytes_and_file_replacement_both_refused',
         'test_fifo_and_symlink_cannot_supply_receipt'}
methods = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in names]
assert len(methods) == 2
base = load(HERE.parent / 'source-stamp-candidate-v1/before/public_hia_service_compiler.py',
            '_original_physical_reader_subset')
suite = unittest.TestSuite()
for side in ('before', 'after'):
    g3 = load(HERE / side / 'public_hia_service_g3.py', '_original_receipt_subset_' + side)
    namespace = {'__name__': '_receipt_subset_' + side, 'Path': Path, 'os': os,
                 'tempfile': tempfile, 'unittest': unittest, 'g3': g3, 'base': base}
    node = ast.ClassDef(name='OriginalReceiptControls_' + side,
        bases=[ast.Attribute(value=ast.Name(id='unittest', ctx=ast.Load()), attr='TestCase', ctx=ast.Load())],
        keywords=[], body=methods, decorator_list=[], type_params=[])
    module = ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[]))
    exec(compile(module, str(SOURCE), 'exec', dont_inherit=True), namespace)
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(namespace[node.name]))

if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    assert result.testsRun == 4 and not result.skipped and not result.expectedFailures
    raise SystemExit(0 if result.wasSuccessful() else 1)
