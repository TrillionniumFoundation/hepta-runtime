from pathlib import Path
import hashlib
import json
import sys
import time
import types
import unittest

ROOT = Path('/workspace/scratch/a205089b3e5e/runtime-recovery-20261218')
REPO = ROOT / 'repository'
OUT = ROOT / 'main-e615-review-v1'
modules, counts, sources = [], {}, {}
for name in ('test_hia_explicit_product_integration', 'test_hia_scalar_call_mcp_integration'):
    path = REPO / 'tests' / (name + '.py')
    raw = path.read_bytes()
    sources[path.relative_to(REPO).as_posix()] = {
        'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    suite = unittest.defaultTestLoader.loadTestsFromModule(module)
    counts[name] = suite.countTestCases()
    modules.append(suite)
suite = unittest.TestSuite(modules)
expected = suite.countTestCases()
assert expected > 0 and all(counts.values())
started = time.monotonic()
result = unittest.TextTestRunner(verbosity=2).run(suite)
source_equal = all((lambda raw: len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'])
                   ((REPO / name).read_bytes()) for name, row in sources.items())
report = {'schema': 'hia.runtime-main-e615-original-source-controls.v1',
          'source_commit': 'e6156de9569790e706d1af7c3b2158210ebee78f',
          'integration_parent': '66dfd91b9447e1a858a914790bc7e2389d76ecd0',
          'python': sys.version, 'modules': counts, 'expected': expected,
          'tests_run': result.testsRun, 'failures': len(result.failures),
          'errors': len(result.errors), 'skips': len(result.skipped),
          'expected_failures': len(result.expectedFailures),
          'unexpected_successes': len(result.unexpectedSuccesses),
          'sources': sources, 'sources_before_after_equal': source_equal,
          'seconds': time.monotonic() - started, 'native_calls': 0}
passed = (expected == result.testsRun and source_equal and result.wasSuccessful()
          and not (result.failures or result.errors or result.skipped
                   or result.expectedFailures or result.unexpectedSuccesses))
report['status'] = 'PASS' if passed else 'FAIL'
(OUT / 'SOURCE_CONTROLS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
print(json.dumps(report))
raise SystemExit(0 if passed else 1)
