"""Real nested capsule domains; no compiler or business calls."""
from pathlib import Path
import os
import tempfile
import types
import unittest

path = Path(__file__).with_name('readonly_capsule.py')
cap = types.ModuleType('_readonly_membership_controls'); cap.__file__ = str(path)
exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), cap.__dict__)


class MembershipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source = self.root/'source.bin'; self.source.write_bytes(b'whole original bytes')

    def collector(self):
        result = cap.Collector(self.root/'capture')
        for name in ('source.py', 'source/child.py', 'source-2/file', 'source-2.py'):
            result.add(self.source, name)
        return result

    def test_component_order_difference_preserves_complete_domain(self):
        collector = self.collector()
        self.assertNotEqual(tuple(str(p.relative_to(collector.root)) for p in
            sorted(collector.root.rglob('*')) if p.is_file()), tuple(sorted(collector.files)))
        self.assertEqual(cap.membership(collector.root), tuple(sorted(collector.files)))
        seal = collector.seal({'synthetic_data_only': True})
        reader = cap.Capsule(collector.root, seal['source']['sha256'])
        reader.recheck(); collector.finish()

    def test_unclaimed_nested_member_still_rejected(self):
        collector = self.collector()
        (collector.root/'source/extra.py').write_bytes(b'unclaimed')
        with self.assertRaisesRegex(ValueError, 'unclaimed file'):
            collector.seal({'synthetic_data_only': True})

    def test_missing_member_still_rejected(self):
        collector = self.collector(); (collector.root/'source.py').unlink()
        with self.assertRaises((FileNotFoundError, ValueError)):
            collector.seal({'synthetic_data_only': True})

    def test_same_bytes_inode_replacement_still_rejected(self):
        collector = self.collector()
        seal = collector.seal({'synthetic_data_only': True})
        reader = cap.Capsule(collector.root, seal['source']['sha256'])
        target = collector.root/'source.py'; replacement = self.root/'replacement'
        replacement.write_bytes(target.read_bytes()); replacement.chmod(target.stat().st_mode & 0o777)
        os.replace(replacement, target)
        with self.assertRaisesRegex(ValueError, 'physical identity'): reader.recheck()
        with self.assertRaisesRegex(ValueError, 'copy changed'): collector.finish()


if __name__ == '__main__': unittest.main()
