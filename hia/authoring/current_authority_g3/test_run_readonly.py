"""Actual file/argv boundaries for the four-gate driver; no HIA execution."""
from pathlib import Path
import json
import os
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE=Path(__file__).resolve().parent
driver=types.ModuleType('_readonly_four_gate_controls');driver.__file__=str(HERE/'run_readonly.py')
exec(compile((HERE/'run_readonly.py').read_bytes(),driver.__file__,'exec',dont_inherit=True),driver.__dict__)

class ReadonlyOrchestratorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()

    def origin(self,name,raw):
        path=self.root/name;path.write_bytes(raw);path.chmod(0o644)
        read,stamp=driver.regular(path)
        return path,{'path':str(path),**driver.pin(read),'mode':0o644,'identity':list(stamp)}

    def test_complete_origin_bytes_and_identity_rechecked(self):
        rows=dict((str(path),row) for path,row in
                  (self.origin('empty',b''),self.origin('full',b'whole prefix\x00full suffix')))
        capsule=types.SimpleNamespace(origins=rows)
        first=driver.live_origins(capsule)
        self.assertEqual(first['files'],2);self.assertTrue(first['complete_original_bytes_and_identities_checked'])
        self.assertEqual(first,driver.live_origins(capsule))

    def test_same_length_original_change_refused(self):
        path,row=self.origin('input',b'actual bytes')
        path.write_bytes(b'changed data')
        with self.assertRaisesRegex(ValueError,'actual original source'):
            driver.live_origins(types.SimpleNamespace(origins={str(path):row}))

    def test_same_bytes_replacement_inode_refused(self):
        path,row=self.origin('input',b'actual bytes')
        replacement=self.root/'other';replacement.write_bytes(path.read_bytes());replacement.chmod(0o644)
        os.replace(replacement,path)
        with self.assertRaisesRegex(ValueError,'actual original source'):
            driver.live_origins(types.SimpleNamespace(origins={str(path):row}))

    def test_mode_only_change_refused(self):
        path,row=self.origin('input',b'actual bytes');path.chmod(0o600)
        with self.assertRaisesRegex(ValueError,'actual original source'):
            driver.live_origins(types.SimpleNamespace(origins={str(path):row}))

    def test_alias_hardlink_and_fifo_rejected_without_blocking(self):
        target=self.root/'file';target.write_bytes(b'actual')
        alias=self.root/'alias';alias.symlink_to(target)
        with self.assertRaisesRegex(ValueError,'canonical'):driver.regular(alias)
        hard=self.root/'hard';os.link(target,hard)
        with self.assertRaisesRegex(ValueError,'single-link'):driver.regular(hard)
        fifo=self.root/'fifo';os.mkfifo(fifo)
        with self.assertRaisesRegex(ValueError,'single-link'):driver.regular(fifo)

    def test_existing_output_refuses_before_reader_or_capsule_access(self):
        out=self.root/'out';out.mkdir()
        class NoPath:
            def __fspath__(self):raise AssertionError('existing output reached supplied input')
        args=types.SimpleNamespace(output=out,semantic_reader=NoPath(),capture=NoPath(),
            source_sha256='0'*64,semantic_reader_sha256='0'*64)
        with mock.patch.object(driver,'regular',side_effect=AssertionError('source read before exclusive claim')):
            with self.assertRaises(FileExistsError):driver.run(args)
        self.assertEqual(list(out.iterdir()),[])

    def test_new_output_has_private_mode_and_alias_parent_is_refused(self):
        output=driver.fresh_output(self.root/'out')
        self.assertEqual(stat.S_IMODE(output.stat().st_mode),0o700)
        alias=self.root/'alias';alias.symlink_to(output,target_is_directory=True)
        with self.assertRaisesRegex(ValueError,'parent is not canonical'):
            driver.fresh_output(alias/'forbidden')
        self.assertFalse((output/'forbidden').exists())

    def test_captured_module_does_not_execute_replacement_path_bytes(self):
        path=self.root/'program.py';path.write_text('raise AssertionError("replacement executed")\n')
        module=driver.source_module('_read_only_source_fixture',path,b'actual=715\n')
        self.assertEqual(module.actual,715)
        self.assertNotIn('_read_only_source_fixture',sys.modules)

    def test_literal_child_executes_complete_capture_and_preserves_argv(self):
        path=self.root/'program.py';path.write_text('raise AssertionError("replacement executed")\n')
        raw=b'import json,sys\nprint(json.dumps({"actual":715,"argv":sys.argv}))\n'
        completed=subprocess.run([sys.executable,'-I','-B','-c',driver.bootstrap(path,raw),'--one','full value'],
            check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=3)
        self.assertEqual(json.loads(completed.stdout),{'actual':715,'argv':[str(path),'--one','full value']})
        self.assertEqual(completed.stderr,b'')

    def test_wrong_source_pin_leaves_incomplete_receipt_and_no_gate_process(self):
        path=self.root/'program.py';path.write_text('raise AssertionError("wrong source executed")\n')
        args=types.SimpleNamespace(output=self.root/'out',semantic_reader=path,capture=self.root/'missing',
            source_sha256='0'*64,semantic_reader_sha256='0'*64)
        with mock.patch.object(driver,'source_module',side_effect=AssertionError('wrong pin executed')):
            with self.assertRaisesRegex(ValueError,'selected semantic program'):driver.run(args)
        report=json.loads((args.output/'RESULT.json').read_bytes())
        self.assertEqual(report['status'],'INCOMPLETE');self.assertNotIn('processes',report)
        self.assertEqual(report['native_or_rust_executions'],0)
        self.assertFalse(report['whole_public_runtime_qualified'])

if __name__=='__main__':unittest.main()
