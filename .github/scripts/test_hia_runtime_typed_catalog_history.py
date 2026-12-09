"""Current typed-catalog history controls; retained source is comparison data."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PREPARE = '.github/scripts/hia_native_prepare.py'
HISTORY = '.github/scripts/hia_runtime_typed_catalog_history.py'
RETAINED = 'authoring/typed_workspace_catalog_v3/public_base/'


def module(path):
    raw = path.read_bytes()
    namespace = {'__name__': 'typed_history_control_input', '__file__': str(path)}
    exec(compile(raw, str(path), 'exec', dont_inherit=True), namespace)
    return namespace


class TypedCatalogHistoricalSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = module(ROOT / PREPARE)
        cls.history = module(ROOT / HISTORY)
        cls.catalog = module(ROOT / cls.history['CATALOG_HELPER'])
        cls.retained = module(ROOT / (RETAINED + PREPARE))
        cls.names = {PREPARE, HISTORY, cls.history['CATALOG_HELPER'], cls.history['MAIN_MAP'],
                     *cls.history['MAIN_FILES'], *cls.history['CATALOG_FILES'],
                     *cls.catalog['SOURCE_FILES']}
        cls.names.update(cls.catalog[key] for key in ('RELATION', 'BUILDER', 'PRIOR_VALIDATOR',
                                                      'PRIOR_COMPOSITION', 'VALIDATOR', 'COMPOSITION'))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hia-typed-history-control-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'current'
        self.root.mkdir()
        for name in sorted(self.names):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
            path.chmod(0o644)

    def write(self, name, raw):
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o644)

    def reject(self):
        with self.assertRaises((ValueError, OSError, KeyError)):
            self.current['historical_catalog'](self.root)

    def old_view(self):
        view = self.root.parent / 'preceding'
        shutil.copytree(self.root, view)
        for name in self.catalog['SOURCE_FILES']:
            path = view / name
            path.write_bytes((ROOT / (RETAINED + name)).read_bytes())
            path.chmod(0o644)
        return view

    def test_main_and_catalog_match_independently_retained_complete_bodies(self):
        current_main, main_report = self.current['historical_runtime_main_convergence'](self.root)
        current_catalog, catalog_report = self.current['historical_catalog'](self.root)
        view = self.old_view()
        old_main, old_main_report = self.retained['historical_runtime_main_convergence'](view)
        old_catalog, old_catalog_report = self.retained['historical_catalog'](view)
        self.assertEqual(current_main, old_main)
        self.assertEqual(current_catalog, old_catalog)
        self.assertEqual(len(current_main), 12)
        self.assertEqual(len(current_catalog), 2)
        self.assertEqual(main_report['historical_data_files'], old_main_report['historical_data_files'])
        self.assertEqual(catalog_report['preceding_catalog_relation'], old_catalog_report)
        for report in (main_report, catalog_report):
            self.assertTrue(report['private_comparison_domain_and_physical_files_checked'])
            for flag in self.history['FALSE_FLAGS']:
                self.assertFalse(report[flag])

    def test_current_observation_keeps_actual_server_and_is_repeatable(self):
        first = self.current['historical_runtime_main_convergence'](self.root)
        second = self.current['historical_runtime_main_convergence'](self.root)
        self.assertEqual(first, second)
        raw = (self.root / self.history['SERVER']).read_bytes()
        report = first[1]
        self.assertEqual(report['current_files'][self.history['SERVER']]['sha256'],
                         hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(report['current_files'][self.history['SERVER']],
                            report['preceding_main_convergence']['current_files'][self.history['SERVER']])
        self.assertEqual(self.current['historical_catalog'](self.root),
                         self.current['historical_catalog'](self.root))

    def test_complete_four_file_tuple_is_required(self):
        for name in self.catalog['SOURCE_FILES']:
            with self.subTest(name=name):
                path = self.root / name
                raw = path.read_bytes()
                path.unlink()
                self.reject()
                self.write(name, raw)

    def test_mixed_old_server_is_refused(self):
        name = self.history['SERVER']
        self.write(name, (ROOT / (RETAINED + name)).read_bytes())
        self.reject()

    def test_undeclared_workspace_format_reaches_an_exact_refusal(self):
        name = self.history['CATALOG']
        raw = (self.root / name).read_bytes()
        self.assertEqual(raw.count(b'"typed-workspace-json.v3"'), 1)
        self.write(name, raw.replace(b'"typed-workspace-json.v3"', b'"typed-workspace-json.v99"'))
        self.reject()

    def test_actual_catalog_helper_source_is_pinned(self):
        name = self.history['CATALOG_HELPER']
        self.write(name, (self.root / name).read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'catalog helper differs'):
            self.current['historical_catalog'](self.root)

    def test_history_helper_source_is_pinned_before_execution(self):
        self.write(HISTORY, (self.root / HISTORY).read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'historical reader source differs'):
            self.current['historical_catalog'](self.root)

    def test_stale_selected_native_validator_is_refused(self):
        self.write(self.catalog['VALIDATOR'], (self.root / self.catalog['PRIOR_VALIDATOR']).read_bytes())
        self.reject()

    def test_composition_cannot_claim_native_or_production_success(self):
        name = self.catalog['COMPOSITION']
        raw = (self.root / name).read_bytes()
        for flag in ('native_executed', 'production_activated', 'new_workspace_semantics_qualified'):
            with self.subTest(flag=flag):
                value = json.loads(raw)
                value[flag] = True
                self.write(name, self.catalog['encoded'](value))
                self.reject()
        self.write(name, raw)

    def test_complete_original_main_relation_remains_mandatory(self):
        name = self.history['MAIN_MAP']
        self.write(name, (self.root / name).read_bytes() + b'\n')
        with self.assertRaisesRegex(ValueError, 'main convergence relation changed'):
            self.current['historical_runtime_main_convergence'](self.root)

    def test_modes_symlinks_and_hardlinks_are_refusals(self):
        name = self.history['CATALOG']
        path = self.root / name
        raw = path.read_bytes()
        path.chmod(0o600)
        self.reject()
        path.chmod(0o644)
        other = self.root.parent / 'alternate.json'
        other.write_bytes(raw)
        other.chmod(0o644)
        path.unlink()
        path.symlink_to(other)
        self.reject()
        path.unlink()
        os.link(other, path)
        self.reject()
        path.unlink()
        self.write(name, raw)
        self.current['historical_catalog'](self.root)

    def test_same_bytes_source_inode_replacement_during_reader_is_refused(self):
        def reader(view):
            result = self.current['_historical_runtime_main_convergence_before_typed'](view)
            path = self.root / self.history['SERVER']
            replacement = path.with_name('replacement.rs')
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o644)
            os.replace(replacement, path)
            return result
        with self.assertRaisesRegex(ValueError, 'complete physical source changed'):
            self.history['main_convergence'](self.root, reader)

    def test_same_bytes_comparison_inode_replacement_is_refused(self):
        def reader(view):
            result = self.current['_historical_runtime_main_convergence_before_typed'](view)
            path = view / self.history['SERVER']
            replacement = path.with_name('replacement.rs')
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o644)
            os.replace(replacement, path)
            return result
        with self.assertRaisesRegex(ValueError, 'comparison physical file changed'):
            self.history['main_convergence'](self.root, reader)

    def test_extra_comparison_file_is_refused(self):
        def reader(view):
            result = self.current['_historical_runtime_main_convergence_before_typed'](view)
            (view / 'unexpected.txt').write_text('not part of the admitted domain')
            return result
        with self.assertRaisesRegex(ValueError, 'comparison domain changed'):
            self.history['main_convergence'](self.root, reader)

    def test_terminal_readback_runs_when_retained_reader_raises(self):
        def reader(view):
            path = self.root / self.history['SERVER']
            path.write_bytes(path.read_bytes() + b'\n')
            raise ValueError('retained reader failed')
        with self.assertRaisesRegex(ValueError, 'complete physical source changed'):
            self.history['main_convergence'](self.root, reader)

    def test_complete_native_projection_retains_original_1539_and_1554_domains(self):
        restored, excluded, report = self.current['historical_native_graph'](ROOT)
        self.assertEqual(report['complete_prior_bound_sources'], 1539)
        self.assertEqual(report['public_extension_prior_source_count'], 1554)
        self.assertEqual(report['historical_input_native_sources'], 296)
        self.assertTrue(report['complete_prior_source_bytes_and_modes_checked'])
        self.assertIn(self.catalog['VALIDATOR'], excluded)
        self.assertEqual(report['public_extension_source_relation']['sha256'],
                         hashlib.sha256((ROOT / '.github/scripts/hia_runtime_public_source_relation.json').read_bytes()).hexdigest())
        self.assertEqual(set(restored), {'native/runtime_mcp_sources.json',
            'scripts/hia_native_build.py', 'scripts/hia_native_runtime_mcp_build.py',
            'scripts/public_nine_build.py', 'src/mcp/hia_tool_catalog.json'})
        for flag in ('current_product_qualified', 'historical_pass_relabelled', 'production_activated'):
            self.assertFalse(report[flag])

    def test_both_ci_lanes_run_the_new_current_controls(self):
        command = "/usr/bin/python3 -B -m unittest discover -s .github/scripts -p 'test_hia_runtime_typed_catalog_history.py' -v"
        self.assertEqual((ROOT / '.github/workflows/ci.yml').read_text().count(command), 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
