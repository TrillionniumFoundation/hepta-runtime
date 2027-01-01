#!/usr/bin/env python3
"""Large-domain read grouping controls; no native or product qualification."""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

R = Path(__file__).resolve().parents[3]
HERE = R / 'hia/authoring/current_g3_session_v1'
def module(name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value
legacy = module('_fine_group_original_controls', HERE / 'source_controls.py')
a, selection = legacy.a, legacy.selection
base = module('_fine_group_original_source_reader', R / 'hia/scripts/public_hia_service_compiler.py')
CAPTURE = selection.capture_file
FrozenFile = selection.FrozenFile
PARENT = os.getpid()
TRACE = None
DELAY_FIRST = False

def traced_capture(path, limit):
    if os.getpid() != PARENT and DELAY_FIRST and path.name == 'f000.bin':
        time.sleep(0.05)
    item = CAPTURE(path, limit)
    if TRACE is not None:
        raw = (json.dumps({'pid':os.getpid(),'path':str(path),'bytes':len(item.raw)})+'\n').encode()
        fd = os.open(TRACE / (str(os.getpid())+'.jsonl'), os.O_WRONLY|os.O_CREAT|os.O_APPEND, 0o600)
        try:
            assert os.write(fd, raw) == len(raw)
        finally:
            os.close(fd)
    return item

def outcome(call):
    try:
        call()
    except (ValueError, OSError, RuntimeError) as error:
        return type(error).__name__, str(error)
    return 'accepted', None

def serial(captures):
    for item in captures:
        item.recheck()

class FineGroupsControls(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        global TRACE, DELAY_FIRST
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            TRACE, DELAY_FIRST = root/'trace', False
            TRACE.mkdir()
            trees = []
            content = [b'' if i==17 else b'z'*((1<<20)+19) if i==33
                       else ('row-%03d'%i).encode() for i in range(65)]
            for name in ('baseline','generations'):
                folder = root/name
                folder.mkdir(mode=0o700)
                for i,raw in enumerate(content):
                    p=folder/('f%03d.bin'%i);p.write_bytes(raw);p.chmod(0o600)
                trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(folder,selection)))
            folder=root/'frozen';folder.mkdir()
            captured=[]
            for i,raw in enumerate(content):
                p=folder/('f%03d.bin'%i);p.write_bytes(raw);p.chmod(0o600)
                captured.append(CAPTURE(p,len(raw)))
            captured=tuple(captured+[captured[0],captured[17]])
            source=root/'source';source.mkdir();rows=[]
            for i,raw in enumerate(content):
                name='f%03d.bin'%i;p=source/name;p.write_bytes(raw);p.chmod(0o644)
                blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
                rows.append(b'100644 blob '+blob.encode()+b'\t'+name.encode())
            rows=tuple(rows+[rows[0],rows[17]])
            with mock.patch.object(selection,'capture_file',traced_capture):
                ordered,batches=a.frozen_file_batches(captured,selection)
                self.assertEqual(len(batches),1)
                pool=a.CompleteEvidenceReadPool(tuple(trees),4,
                    source_inputs=(source,base.read_source_member,base.source_reader_binding()),
                    frozen_batches=batches)
                self.clear()
                try:
                    yield root,tuple(trees),captured,ordered,batches[0],pool,source,rows
                finally:
                    processes=tuple((pool.executor._processes or {}).values())
                    pool.close()
                    self.assertTrue(all(p.exitcode is not None and not p.is_alive() for p in processes))
                    self.assertFalse(pool.active)

    def clear(self):
        for p in TRACE.iterdir():p.unlink()

    def rows(self):
        return [json.loads(line) for p in TRACE.iterdir() for line in p.read_text().splitlines()]

    @contextlib.contextmanager
    def submissions(self,pool):
        recorded=[];submit=pool.executor.submit
        def tracked(function,*args):
            future=submit(function,*args)
            recorded.append((function,args,future))
            return future
        with mock.patch.object(pool.executor,'submit',tracked):
            yield recorded
        self.assertTrue(all(future.done() for _,_,future in recorded))

    def test_complete_large_empty_repeated_frozen_and_evidence_are_read_twice(self):
        with self.fixture() as (_,trees,captures,ordered,_batch,pool,_source,_rows):
            with self.submissions(pool) as submitted:
                for _ in range(2):
                    serial(ordered)
                    for tree in trees:tree.recheck()
            self.assertEqual(len(submitted),32*3*2)
            expected=[(str(x.path),len(x.raw)) for x in captures]*2
            expected += [(str(t.original.root/name),size)
                for t in trees for name,_identity,size,_digest,_raw in t.rows]*2
            actual=self.rows()
            self.assertEqual(sorted((x['path'],x['bytes']) for x in actual),sorted(expected))
            self.assertTrue(all(x['pid']!=PARENT for x in actual))
            self.assertEqual(len(pool.executor._processes),4)
            self.assertTrue(any(x['bytes']>1<<20 for x in actual))
            self.assertTrue(any(x['bytes']==0 for x in actual))

    def test_source_order_fields_and_repetitions_are_complete(self):
        with self.fixture() as (_root,_trees,_captured,_ordered,_batch,pool,source,rows):
            expected=tuple(base.read_source_member(source,row,'kind','source:') for row in rows)
            for _ in range(2):
                with self.submissions(pool) as submitted:
                    result=pool.read_sources(source,rows,'kind','source:')
                self.assertEqual(result,expected)
                self.assertEqual(len(submitted),32)
                groups=[args[0] for _,args,_ in submitted]
                self.assertEqual(tuple(row for group in groups for row in group),rows)
                self.assertTrue(all(group for group in groups))
            self.assertEqual(len(pool.executor._processes),4)

    def test_small_domains_keep_original_four_groups(self):
        with self.fixture() as (_root,_trees,_captured,_ordered,_batch,pool,source,rows):
            for count in (0,1,9,31,32,33,67):
                domain=rows[:count]
                with self.submissions(pool) as submitted:
                    got=pool.read_sources(source,domain,'kind','source:')
                self.assertEqual(got,tuple(base.read_source_member(source,row,'kind','source:') for row in domain))
                self.assertEqual(len(submitted),4 if count<32 else 32)
                self.assertEqual(tuple(row for _,args,_ in submitted for row in args[0]),domain)

    def test_late_large_last_byte_refusal_matches_every_original_reader(self):
        for kind in ('frozen','evidence','source'):
            with self.subTest(kind=kind),self.fixture() as (_,trees,captured,ordered,_batch,pool,source,rows):
                if kind=='frozen':
                    p=captured[33].path;before=lambda:serial(captured);after=lambda:serial(ordered)
                elif kind=='evidence':
                    p=trees[0].original.root/'f033.bin';before=trees[0].original.recheck;after=trees[0].recheck
                else:
                    p=source/'f033.bin'
                    before=lambda:tuple(base.read_source_member(source,row,'kind','source:') for row in rows)
                    after=lambda:pool.read_sources(source,rows,'kind','source:')
                p.write_bytes(p.read_bytes()[:-1]+b'X')
                expected=outcome(before);self.assertNotEqual(expected[0],'accepted')
                self.assertEqual(outcome(after),expected)

    def test_slow_earliest_file_error_precedes_later_group_error(self):
        global DELAY_FIRST
        with self.fixture() as (_,_,captured,ordered,_batch,pool,_source,_rows):
            captured[0].path.write_bytes(b'bad-000')
            captured[64].path.write_bytes(b'bad-064')
            expected=outcome(lambda:serial(captured))
            self.clear();DELAY_FIRST=True
            with self.submissions(pool) as submitted:
                self.assertEqual(outcome(lambda:serial(ordered)),expected)
            self.assertEqual(len(submitted),32)
            self.assertTrue(pool.failed)
            with self.assertRaisesRegex(ValueError,'not live'):serial(ordered)

    def test_parent_prefix_binding_after_fork_preserves_earlier_byte_error(self):
        with self.fixture() as (_,_,captured,ordered,_batch,pool,_source,_rows):
            serial(ordered)
            captured[12].path.write_bytes(b'bad-012')
            expected=outcome(lambda:serial(captured))
            object.__setattr__(captured[48],'raw',bytearray(captured[48].raw))
            self.clear()
            with self.submissions(pool) as submitted:
                self.assertEqual(outcome(lambda:serial(ordered)),expected)
            self.assertEqual(tuple(i for _,args,_ in submitted for i in args[1]),tuple(range(48)))
            self.assertTrue(pool.failed)

    def test_submit_failure_collects_all_prior_real_readers_before_error(self):
        with self.fixture() as (_,_,captured,ordered,_batch,pool,_source,_rows):
            captured[0].path.write_bytes(b'bad-000')
            expected=outcome(lambda:serial(captured))
            self.clear();real=pool.executor.submit;submitted=[]
            def submit(function,*args):
                if len(submitted)==5:raise RuntimeError('sixth real submission refused')
                future=real(function,*args);submitted.append(future);return future
            with mock.patch.object(pool.executor,'submit',submit):
                self.assertEqual(outcome(lambda:serial(ordered)),expected)
            self.assertEqual(len(submitted),5)
            self.assertTrue(all(future.done() for future in submitted))
            self.assertTrue(pool.failed)
            self.assertTrue(all(x['pid']!=PARENT for x in self.rows()))

    def test_source_earlier_byte_refusal_precedes_later_kind(self):
        with self.fixture() as (_,_,_captured,_ordered,_batch,pool,source,rows):
            (source/'f001.bin').write_bytes(b'bad-001')
            changed=list(rows);changed[64]=changed[64].replace(b'100644 blob ',b'040000 tree ',1)
            changed=tuple(changed)
            expected=outcome(lambda:tuple(base.read_source_member(source,row,'kind','source:') for row in changed))
            with self.submissions(pool) as submitted:
                self.assertEqual(outcome(lambda:pool.read_sources(source,changed,'kind','source:')),expected)
            self.assertEqual(len(submitted),32);self.assertTrue(pool.failed)

    def test_large_evidence_extra_inventory_refuses_before_worker_submission(self):
        with self.fixture() as (_,trees,_captured,_ordered,_batch,pool,_source,_rows):
            (trees[0].original.root/'extra').write_bytes(b'extra')
            expected=outcome(trees[0].original.recheck)
            with mock.patch.object(pool.executor,'submit',wraps=pool.executor.submit) as submit:
                self.assertEqual(outcome(trees[0].recheck),expected)
                submit.assert_not_called()

if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(FineGroupsControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('all large-domain read-group controls must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
