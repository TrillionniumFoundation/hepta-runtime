"""Pure data/source controls; no compiler or native target is executed."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import build_legacy_baseline as c


class SourceControls(unittest.TestCase):
    def test_git_bytes_with_hidden_index_edit(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d).resolve()
            subprocess.run(['git','init','-q',str(p)],check=True)
            source=p/'source.py';source.write_text('value=1\n')
            subprocess.run(['git','-C',str(p),'add','source.py'],check=True)
            subprocess.run(['git','-C',str(p),'-c','user.name=HIA control','-c',
                'user.email=hia-control@invalid','commit','-qm','fixture'],check=True)
            expected={k:c.git(p,'rev-parse',v).decode().strip() for k,v in
                      [('commit','HEAD'),('tree','HEAD^{tree}')]}
            self.assertEqual(set(c.source_capture(p,expected)['files']),{'source.py'})
            subprocess.run(['git','-C',str(p),'update-index','--assume-unchanged','source.py'],check=True)
            source.write_text('value=2\n')
            with self.assertRaisesRegex(ValueError,'physical bytes or mode'):c.source_capture(p,expected)

    def test_duplicate_json(self):
        with self.assertRaisesRegex(ValueError,'duplicate JSON'):
            json.loads('{"x":1,"x":2}',object_pairs_hook=c.unique)

    def test_fifo(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()/'fifo';os.mkfifo(p)
            with self.assertRaisesRegex(ValueError,'regular canonical'):c.file_identity(p)

    def test_aliases(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve();f=p/'source';f.write_bytes(b'full');a=p/'alias';a.symlink_to(f)
            with self.assertRaisesRegex(ValueError,'regular canonical'):c.file_identity(a)
            a.unlink();os.link(f,a)
            with self.assertRaisesRegex(ValueError,'regular canonical'):c.file_identity(f)

    def test_empty_log(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()/'stderr';p.write_bytes(b'')
            self.assertEqual(c.short_pin(p),c.pin(b''))


class RawControls(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.p=Path(self.t.name).resolve()
        helper=self.p/'service-status-helper';helper.write_bytes(b'pure data control, not native machine code')
        self.expected_helper=c.short_pin(helper)
        for n in ('policy','observation','actual'):(self.p/n).mkdir()
        self.put('policy/observations.json',[dict(case=str(i),actual=i,expected=i,exact=True) for i in range(328)])
        self.put('policy/RESULT.json',dict(cases=328,exact=True,native_image_executed=True,
            semantic_fallback=False,public_route_qualified=False,
            observations_sha256=c.short_pin(self.p/'policy/observations.json')['sha256']))
        observations=[dict(case=str(i),actual_utf8='{"v":'+str(i)+'}',expected={'v':i},
                           exact_value=True,exact_canonical=True) for i in range(490)]
        controls=[dict(case='malformed',returned=0xffffffff) for _ in range(31)]
        controls += [dict(case='capacity',returned=0xfffffffe) for _ in range(5)]
        for n,rows in [('observations.jsonl',observations),('controls.jsonl',controls)]:
            (self.p/'observation'/n).write_text(''.join(json.dumps(r)+'\n' for r in rows))
        self.put('observation/RESULT.json',dict(exact_original_observations=490,admission_controls=36,
            passed=True,native_image_executed=True,semantic_python_fallback=False,public_route_qualified=False,
            original_sha256=c.REFERENCE['sha256'],files={n:c.short_pin(self.p/'observation'/n)
              for n in ['observations.jsonl','controls.jsonl']}))
        for i in range(12):
            raw=('{"v":'+str(i)+'}').encode().hex()
            self.put('actual/case-'+str(i)+'.json',dict(case=str(i),exact_value=True,
                exact_canonical=True,native_return=0,original_return=0,native_stdout_hex=raw,original_stdout_hex=raw))
        self.put('actual/invalid.json',[dict(returncode=64,stdout_hex='') for _ in range(4)])
        lifecycle=dict(native_return=130,original_child_gone=True)
        self.put('actual/cancel.json',lifecycle);self.put('actual/output-owner-closed.json',lifecycle)
        self.put('actual/RESULT.json',dict(original_differentials=12,invalid_requests=4,all_exact_values=True,
            all_exact_canonical=True,actual_systemctl_executed=True,dynamic_capture=True,
            application_capture_byte_cap=None,native_image_executed=True,semantic_python_fallback=False,
            public_route_qualified=False,cancellation=lifecycle,output_owner_closed=lifecycle,
            pins=dict(helper=self.expected_helper['sha256'],original=c.REFERENCE['sha256'])))

    def tearDown(self):self.t.cleanup()
    def put(self,n,v):(self.p/n).write_bytes(c.encode(v))
    def validate(self):return c.validate_qualifications(self.p,self.expected_helper)

    def test_complete_data_fixture(self):
        self.assertEqual(set(self.validate()),{'policy','observation','actual'})

    def test_default_still_requires_original_legacy_executable(self):
        with self.assertRaisesRegex(ValueError,'helper executable'):
            c.validate_qualifications(self.p)

    def test_different_explicit_pin_and_wrong_pin(self):
        helper=self.p/'service-status-helper';helper.write_bytes(b'a second explicitly selected data-only fixture')
        expected=c.short_pin(helper)
        row=c.document(self.p/'actual/RESULT.json');row['pins']['helper']=expected['sha256']
        self.put('actual/RESULT.json',row)
        self.assertEqual(set(c.validate_qualifications(self.p,expected)),{'policy','observation','actual'})
        with self.assertRaisesRegex(ValueError,'helper executable'):
            c.validate_qualifications(self.p,self.expected_helper)
        with self.assertRaisesRegex(ValueError,'helper executable'):
            c.validate_qualifications(self.p,dict(expected,bytes=expected['bytes']+1))

    def test_missing_policy_raw(self):
        rows=c.document(self.p/'policy/observations.json');rows.pop();self.put('policy/observations.json',rows)
        with self.assertRaisesRegex(ValueError,'328 policy'):self.validate()

    def test_missing_actual_row(self):
        (self.p/'actual/case-4.json').unlink()
        with self.assertRaisesRegex(ValueError,'twelve actual'):self.validate()

    def test_failed_reap(self):
        r=c.document(self.p/'actual/RESULT.json');r['cancellation']['original_child_gone']=False
        self.put('actual/RESULT.json',r);self.put('actual/cancel.json',r['cancellation'])
        with self.assertRaisesRegex(ValueError,'lifecycle'):self.validate()

    def test_observation_semantics_even_with_new_hash(self):
        p=self.p/'observation/observations.jsonl';rows=[json.loads(x) for x in p.read_bytes().splitlines()]
        rows[0]['actual_utf8']='{"v":99}';p.write_text(''.join(json.dumps(r)+'\n' for r in rows))
        r=c.document(self.p/'observation/RESULT.json');r['files'][p.name]=c.short_pin(p)
        self.put('observation/RESULT.json',r)
        with self.assertRaisesRegex(ValueError,'observation rows'):self.validate()


if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not(r.wasSuccessful() and r.testsRun==12 and not r.skipped
                        and not r.expectedFailures and not r.unexpectedSuccesses))
