import importlib.util
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parent
suite = unittest.TestSuite()
for name in ("test_parallel_reader", "test_reader_profile", "test_parent_overlap", "test_parent_overlap_profile"):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
