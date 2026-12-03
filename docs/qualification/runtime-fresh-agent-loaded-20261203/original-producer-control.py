from pathlib import Path
import sys,types,unittest
def load(path,name):
    module=types.ModuleType(name)
    module.__file__=str(path)
    sys.modules[name]=module
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),module.__dict__)
    return module
root=Path('/tmp/runtime-p0-loaded-20261203-v7/tests')
test=load(root/'test_hia_current_native_loaded.py','original_producer_controls')
test.loaded=load(Path('/tmp/runtime-p0-loaded-20261203-v5/tests/hia_current_native_loaded.py'),'original_producer_loaded')
suite=unittest.TestSuite([
test.ReleaseContractControls('test_actual_import_refuses_each_native_producer_even_when_captured'),
test.ReleaseContractControls('test_other_source_cold_compiler_native_package_or_unpinned_solver_refuses')])
result=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
