from pathlib import Path
import sys,types,unittest
def load(path,name):
    module=types.ModuleType(name)
    module.__file__=str(path)
    sys.modules[name]=module
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),module.__dict__)
    return module
root=Path('/tmp/runtime-p0-loaded-20261203-v5/tests')
old=Path('/tmp/runtime-p0-loaded-20261203-v4/tests')
agenttests=load(root/'test_hia_current_native_agent.py','mode_agent_tests')
loadedtests=load(root/'test_hia_current_native_loaded.py','mode_loaded_tests')
agenttests.agent=load(old/'hia_current_native_agent.py','original_mode_agent')
loadedtests.loaded=load(old/'hia_current_native_loaded.py','original_mode_loaded')
suite=unittest.TestSuite([
agenttests.FreshAgentWireControls('test_private_read_rejects_symlink_hardlink_and_mode_drift'),
loadedtests.ReleaseContractControls('test_special_mode_bits_cannot_change_before_or_after_capture')])
result=unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(0 if result.wasSuccessful() else 1)
