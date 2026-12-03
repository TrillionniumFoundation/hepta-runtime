"""Run the preserved original journal parser controls, without native code."""
import pathlib,sys,unittest
if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:raise RuntimeError("isolated original controls")
sys.path.insert(0,str(pathlib.Path(__file__).parent))
suite=unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in ("test_hia_cold_journal_diagnostic","test_native_stdout_prefix"))
if suite.countTestCases()!=44:raise RuntimeError("original44 inventory")
result=unittest.TextTestRunner(verbosity=2).run(suite)
if result.skipped or result.expectedFailures or result.unexpectedSuccesses or result.testsRun!=44 or not result.wasSuccessful():raise SystemExit(1)
