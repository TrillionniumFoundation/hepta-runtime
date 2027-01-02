"""Initial issuance controls, separate from the frozen 30-method suite."""
from pathlib import Path
import sys
import types
import unittest

HERE = Path(__file__).resolve().parent
fixture = types.ModuleType('_physical_initial_fixture')
fixture.__file__ = str(HERE / 'test_physical_byte_pins.py')
exec(compile(Path(fixture.__file__).read_bytes(), fixture.__file__, 'exec', dont_inherit=True), fixture.__dict__)


class InitialIssuanceControls(fixture.PhysicalBytePinControls):
    # Do not include inherited methods in this separate two-control execution.
    def test_constructor_adds_one_private_actual_digest_not_a_public_pin_copy(self):
        counts = []
        for module in (fixture.OLD, fixture.NEW):
            owner, count = fixture.hash_calls(lambda: module.PhysicalFile(self.path, fixture.BASE.read_regular))
            counts.append(count)
            self.assertEqual(owner.pin, fixture.OLD.pin(self.raw))
        self.assertEqual(counts, [1, 2])

    def test_last_constructor_stamp_cannot_forge_the_private_body_or_digest(self):
        observed = []
        for module in (fixture.OLD, fixture.NEW):
            owner = object.__new__(module.PhysicalFile)
            original_stamp = module.PhysicalFile.stamp.__get__(owner)
            calls = [0]
            def stamp():
                value = original_stamp()
                calls[0] += 1
                if calls[0] == 2:
                    owner.pin['sha256'] = '0' * 64
                    owner.raw = b'forged public body'
                return value
            owner.stamp = stamp
            owner.__init__(self.path, fixture.BASE.read_regular)
            observed.append(fixture.outcome(owner.recheck))
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0][2], 'ValueError')


if __name__ == '__main__':
    names = ('test_constructor_adds_one_private_actual_digest_not_a_public_pin_copy',
             'test_last_constructor_stamp_cannot_forge_the_private_body_or_digest')
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(InitialIssuanceControls(name) for name in names))
    assert result.testsRun == 2 and not result.skipped and not result.expectedFailures
    raise SystemExit(0 if result.wasSuccessful() else 1)
