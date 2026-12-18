#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
import contextlib, hashlib, importlib, json, os, stat, subprocess, sys, time, unittest
from pathlib import Path
ROOT = Path('/workspace/scratch/a205089b3e5e/runtime-recovery-20261218/repository')
OUT = ROOT.parent / 'catalog-clear-main-integration-source-v1'
OUT.mkdir(exist_ok=False)
os.umask(0o022)
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'hia/tests'), str(ROOT / 'tests')]
def pin(raw): return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
def encode(value): return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
def inventory():
    rows={}
    for item in subprocess.check_output(['git','-C',str(ROOT),'ls-files','--stage','-z']).split(b'\0'):
        if not item: continue
        meta,name=item.split(b'\t',1);mode,oid,stage=meta.decode().split();assert stage=='0'
        path=ROOT/name.decode();before=path.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and path.resolve()==path
        raw=path.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==oid
        assert stat.S_IMODE(before.st_mode)==(0o755 if mode=='100755' else 0o644)
        assert before.st_mtime_ns==path.stat().st_mtime_ns
        rows[name.decode()]={**pin(raw),'git_blob':oid,'mode':stat.S_IMODE(before.st_mode)}
    return rows
before=inventory();(OUT/'SOURCE_INPUTS.json').write_bytes(encode(before))
report={'schema':'hepta.runtime.catalog-clear-main-integration-source-controls.v1','status':'RUNNING',
    'index_tree':subprocess.check_output(['git','-C',str(ROOT),'write-tree']).decode().strip(),
    'source_files':len(before),'source_inventory':pin(encode(before)),'native_target_calls':0,'runs':[]}
def save(): (OUT/'REPORT.json').write_bytes(encode(report))
save()
groups=[('catalog', ['test_hia_current_public_g3','test_hia_current_loading_transaction',
    'test_hia_current_loading_batch','test_hia_current_build_custody','test_hia_current_full_catalog_g3',
    'test_hia_current_catalog_batch','test_hia_current_pack_custody','test_hia_current_component_custody'],117),
    ('metadata',['test_hia_current_metadata_batch'],11),
    ('clear',['test_hia_current_authority_clear_replay'],15),
    ('main_slot_context',['test_hia_slot_service_author_context'],8)]
for name,modules,declared in groups:
    with (OUT/(name+'.stdout')).open('w') as stdout,(OUT/(name+'.stderr')).open('w') as stderr:
        with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            suites=[unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(module)) for module in modules]
            counts=dict(zip(modules,[s.countTestCases() for s in suites]));suite=unittest.TestSuite(suites);expected=suite.countTestCases()
            assert expected>0 and (declared is None or expected==declared),(counts,expected,declared)
            started=time.monotonic();result=unittest.TextTestRunner(stream=stderr,verbosity=2).run(suite)
    row={'name':name,'suites':counts,'expected':expected,'tests_run':result.testsRun,'seconds':time.monotonic()-started,
         'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),
         'expected_failures':len(result.expectedFailures),'unexpected_successes':len(result.unexpectedSuccesses),
         'stdout':pin((OUT/(name+'.stdout')).read_bytes()),'stderr':pin((OUT/(name+'.stderr')).read_bytes())}
    row['passed']=result.wasSuccessful() and result.testsRun==expected and not any(row[k] for k in ('failures','errors','skipped','expected_failures','unexpected_successes'))
    report['runs'].append(row);save();print(json.dumps(row),flush=True)
    if not row['passed']:
        report['status']='FAIL';save();raise SystemExit(1)
assert inventory()==before
report.update(status='PASS',complete_index_bytes_modes_before_after=True,strict_tests=sum(r['tests_run'] for r in report['runs']))
save();print(json.dumps({'status':report['status'],'strict_tests':report['strict_tests'],'index_tree':report['index_tree']}),flush=True)
