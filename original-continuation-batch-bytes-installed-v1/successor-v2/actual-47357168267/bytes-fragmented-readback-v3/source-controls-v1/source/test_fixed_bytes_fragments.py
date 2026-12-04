#!/usr/bin/env python3
"""Data-only transport controls; no archived program or native gate is executed."""
import ast
import contextlib
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fixed_fragments', HERE/'read_fixed_bytes_fragments.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
helper, _, _ = r.load_helper(HERE/'transport_original_artifact.py')

def full_pin(raw):
    return {**r.pin(raw), 'crc32':'%08x'%(zlib.crc32(raw)&0xffffffff)}

def build_zip(path, *, padding=0, bad_result=False, corrupt_payload=False,
              extra=None, duplicate=False, special=None, stored=False):
    files = {}
    processes, checks = {}, []
    for number, recipe in enumerate(r.RECIPES):
        name = 'process-%02d' % number
        processes[recipe] = [name]
        files[name+'.stdout'] = bytes(range(256)) + recipe.encode()
        files[name+'.stderr'] = b''
        checks.append({'name':name,'exit_code':0,'timed_out':False,'timeout_seconds':180})
    files['original-continuation/view-public-pipeline.json'] = b'{"scope":"source-control-only"}\n'
    files['nested/unselected.bin'] = b'complete unselected physical bytes\0'*7
    binding = {'group':'bytes','invocation':r.NATIVE_INVOCATION,
               'native_sha256':r.NATIVE_SHA256,'recipes':list(r.RECIPES)}
    result = {'original_shard':binding,'status':'ORIGINAL_SHARD_PASS' if not bad_result else 'HOLD',
              'phase':'original_shard_complete','rust_comparison_status':'PARTIAL',
              'original_rust_comparisons':{key:{'status':'PASS'} for key in r.RECIPES},
              'production_activated':False,'whole_runtime_replaced':False,'old_stack_removal_qualified':False,
              'rust_recipe_processes':processes,'checks':checks,'original_shard_elapsed_seconds':1.25}
    if padding:
        result['source_control_padding'] = 'x'*padding
    result_raw = (json.dumps(result,sort_keys=True,separators=(',',':'))+'\n').encode()
    del result
    seal = {'schema':'hepta.runtime.original-shard.v1','binding':binding,
            'files':{name:{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mode':0o644}
                     for name,raw in files.items()},
            'directories':['nested','original-continuation'],
            'report_sha256':hashlib.sha256(result_raw).hexdigest()}
    seal_raw = (json.dumps(seal,sort_keys=True,separators=(',',':'))+'\n').encode()
    members = {r.SEAL:seal_raw,r.RESULT:result_raw,**{'data/'+key:value for key,value in files.items()}}
    if corrupt_payload:
        members['data/nested/unselected.bin'] += b'changed after original seal'
    if extra:
        members.update(extra)
    roots = {r.SEAL:r.pin(seal_raw),r.RESULT:r.pin(result_raw)}
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED,
                         compresslevel=None if stored else 1) as zipped:
        for name,raw in members.items():
            entry=zipfile.ZipInfo(name)
            entry.create_system=3
            entry.compress_type=zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
            entry.external_attr=((special if special and name=='data/nested/unselected.bin'
                                  else stat.S_IFREG|0o600)<<16)
            zipped.writestr(entry,raw)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                zipped.writestr(r.SEAL,seal_raw)
    return roots, members


def mock_transport_commands(root):
    """Synthetic source-control rows; no network or native command was executed."""
    paths = (("original-run.json", "actions/runs/" + str(r.RUN)),
             ("original-jobs.json", "actions/runs/" + str(r.RUN) + "/jobs?per_page=100&filter=latest"),
             ("original-artifact.json", "actions/artifacts/" + str(r.ARTIFACT["id"])),
             ("original-commit.json", "git/commits/" + r.HEAD),
             ("original.zip", "actions/artifacts/" + str(r.ARTIFACT["id"]) + "/zip"))
    rows = []
    for name, path in paths:
        stdout = ({key: r.ARTIFACT[key] for key in ("bytes", "sha256")} if name == "original.zip"
                  else helper_pin((root / name).read_bytes()))
        rows.append({"argv": ["gh", "api", "repos/" + r.REPOSITORY + "/" + path],
                     "returncode": 0, "reaped": True, "stdout": stdout,
                     "stderr": helper_pin((root / (name + ".stderr")).read_bytes())})
    return rows

def helper_pin(raw):
    return {key: r.pin(raw)[key] for key in ("bytes", "sha256")}


class FragmentControls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='hia-bytes-fragment-control-',dir='/tmp')
        self.root=Path(self.temp.name)
        self.archive=self.root/'original.zip'

    def tearDown(self):
        self.temp.cleanup()

    def scan(self, roots, expected=None):
        raw=self.archive.read_bytes()
        expected=expected or {key:r.pin(raw)[key] for key in ('bytes','sha256')}
        report={}
        with mock.patch.object(r,'ROOT_PINS',roots), mock.patch.object(r,'SEAL_SHA256',roots[r.SEAL]['sha256']):
            store=r.scan_zip(helper,self.archive,expected,self.root/'selected',
                             r.Budget(r.time.monotonic_ns()),report)
        return store,report

    def fragments(self, raw=b'complete raw data\0'*29, name='member.bin'):
        budget=r.Budget(r.time.monotonic_ns())
        store=r.Fragments(helper,self.root/'selected',budget,r.DecodedBudget(budget))
        entry=zipfile.ZipInfo(name);entry.file_size=len(raw);entry.CRC=zlib.crc32(raw)&0xffffffff
        try:
            store.write_member(name,0,entry,io.BytesIO(raw))
        except BaseException as error:
            store.__exit__(type(error),error,error.__traceback__)
            raise
        return store

    def test_all_original_semantics_and_complete_raw_streams_reconstruct(self):
        roots,members=build_zip(self.archive)
        store,report=self.scan(roots)
        self.assertTrue(report['complete_original_semantics_verified'])
        self.assertFalse(report['legacy_plain_reader_pass_claimed'])
        self.assertTrue(report['old_plain_reader_hold_preserved'])
        self.assertEqual(len(members),report['member_count'])
        self.assertEqual({key:'PASS' for key in r.RECIPES},report['original_recipe_statuses'])
        self.assertEqual(16,len(report['original_recipe_process_checks']))
        index=helper.strict_json((self.root/'fragment-index.json').read_bytes())
        for member in index['members']:
            raw=b''.join(gzip.decompress((self.root/'selected'/part['path']).read_bytes())
                         for part in member['fragments'])
            self.assertEqual(raw,members[member['name']])
            self.assertEqual(full_pin(raw),{key:member[key] for key in full_pin(raw)})
        self.assertNotIn('data/nested/unselected.bin',store.members)
        self.assertGreater(report['all_decoded_passes_bytes'],report['logical_bytes'])
        self.assertTrue(store.final_physical_verify()['independent_complete_leaf_sha_and_exact_namespace'])

    def test_original_json_over_64_mib_is_retained_losslessly_as_three_frames(self):
        roots,members=build_zip(self.archive,padding=(65<<20)+23)
        with zipfile.ZipFile(self.archive) as archive:
            with self.assertRaisesRegex(ValueError,'exceeds 64 MiB'):
                r.read_member(archive,archive.getinfo(r.RESULT),r.Budget(r.time.monotonic_ns()))
        store,report=self.scan(roots)
        member=store.members[r.RESULT]
        self.assertGreater(member['bytes'],64<<20)
        self.assertEqual(3,len(member['fragments']))
        self.assertEqual([0,32<<20,64<<20],[x['raw_offset'] for x in member['fragments']])
        raw=b''.join(gzip.decompress((self.root/'selected'/x['path']).read_bytes()) for x in member['fragments'])
        self.assertEqual(raw,members[r.RESULT])
        self.assertFalse((self.root/'selected'/r.RESULT).exists())
        self.assertEqual(r.MAX_MEMBER,64<<20)
        self.assertEqual(r.MAX_RETAINED_ENCODED,128<<20)
        self.assertEqual(r.MAX_LOGICAL,16<<30)
        self.assertTrue(report['complete_original_semantics_verified'])

    def test_original_failed_result_remains_refused(self):
        roots,_=build_zip(self.archive,bad_result=True)
        with self.assertRaisesRegex(ValueError,'complete group result'):
            self.scan(roots)

    def test_original_unselected_payload_mutation_is_wholly_read_and_refused(self):
        roots,_=build_zip(self.archive,corrupt_payload=True)
        with self.assertRaisesRegex(ValueError,'payload pin differs'):
            self.scan(roots)

    def test_root_full_pin_mismatch_refuses_before_semantic_parse(self):
        roots,_=build_zip(self.archive)
        roots[r.RESULT]['git_blob']='0'*40
        with self.assertRaisesRegex(ValueError,'root report pin differs'):
            self.scan(roots)

    def test_full_zip_pin_and_member_crc_refuse(self):
        roots,members=build_zip(self.archive,stored=True)
        with self.assertRaisesRegex(ValueError,'original ZIP pin'):
            self.scan(roots,{'bytes':self.archive.stat().st_size,'sha256':'0'*64})
        raw=bytearray(self.archive.read_bytes())
        position=raw.find(members['data/nested/unselected.bin'])
        self.assertGreater(position,0)
        raw[position+9]^=1;self.archive.write_bytes(raw)
        with self.assertRaises(zipfile.BadZipFile):
            self.scan(roots)

    def test_duplicate_and_traversal_member_namespace_refuse(self):
        for kind in ('duplicate','traversal'):
            with self.subTest(kind=kind):
                roots,_=build_zip(self.archive,duplicate=kind=='duplicate',
                                  extra={'../escape':b'x'} if kind=='traversal' else None)
                with self.assertRaises(ValueError):self.scan(roots)
                self.archive.unlink()
        self.assertFalse((self.root.parent/'escape').exists())

    def test_symlink_fifo_and_extra_payload_member_refuse(self):
        for kind in ('symlink','fifo','extra'):
            with self.subTest(kind=kind):
                mode={'symlink':stat.S_IFLNK|0o777,'fifo':stat.S_IFIFO|0o600}.get(kind)
                roots,_=build_zip(self.archive,special=mode,extra={'data/unknown':b'x'} if kind=='extra' else None)
                with self.assertRaises(ValueError):self.scan(roots)
                self.archive.unlink()
        self.assertFalse((self.root/'complete-member-inventory.json').exists())

    def test_all_decode_passes_share_the_16_gib_counter(self):
        roots,members=build_zip(self.archive)
        declared=sum(map(len,members.values()))
        with mock.patch.object(r,'MAX_LOGICAL',declared):
            with self.assertRaisesRegex(ValueError,'all decode passes'):
                self.scan(roots)

    def test_fragment_individual_and_total_encoded_caps_refuse(self):
        raw=bytes(range(256))*20
        for cap in ('single','total'):
            with self.subTest(cap=cap), mock.patch.object(r,'MAX_MEMBER' if cap=='single' else 'MAX_RETAINED_ENCODED',32):
                with self.assertRaisesRegex(ValueError,'64 MiB|128 MiB'):
                    store=self.fragments(raw)
            # Failed construction remains owned and is never promoted.
            for child in (self.root/'selected').iterdir():
                self.assertFalse(child.is_file())
            (self.root/'selected').rmdir()

    def test_empty_binary_and_multiple_contiguous_fragments_roundtrip(self):
        for raw in (b'',bytes(range(256))*4):
            with self.subTest(size=len(raw)),mock.patch.object(r,'RAW_FRAGMENT',127):
                with self.fragments(raw) as store:
                    parts=[]
                    self.assertEqual(full_pin(raw),store.reconstruct('member.bin',parts.append))
                    self.assertEqual(raw,b''.join(parts))
                    store.verify_all({'member.bin'})
            for child in (self.root/'selected').rglob('*'):
                if child.is_file():child.unlink()
            for child in sorted((self.root/'selected').iterdir(),reverse=True):child.rmdir()
            (self.root/'selected').rmdir()

    def test_order_offsets_paths_raw_pins_and_count_cannot_be_changed(self):
        with mock.patch.object(r,'RAW_FRAGMENT',127),self.fragments() as store:
            saved=copy.deepcopy(store.members)
            for kind in ('order','offset','path','sha','count'):
                with self.subTest(kind=kind):
                    store.members=copy.deepcopy(saved)
                    row=store.members['member.bin']['fragments'][0]
                    if kind=='order':row['index']=1
                    elif kind=='offset':row['raw_offset']=1
                    elif kind=='path':row['path']='../outside'
                    elif kind=='sha':row['raw']['sha256']='0'*64
                    else:store.members['member.bin']['fragments'].pop()
                    with self.assertRaises(ValueError):store.reconstruct('member.bin')
            store.members=saved

    def test_fragment_bytes_and_same_bytes_inode_replacement_refuse(self):
        for replacement in (False,True):
            with self.subTest(replacement=replacement):
                with self.fragments() as store:
                    path=self.root/'selected'/store.members['member.bin']['fragments'][0]['path']
                    raw=path.read_bytes()
                    if replacement:
                        path.unlink();path.write_bytes(raw);path.chmod(0o644)
                    else:path.write_bytes(raw+b'late')
                    with self.assertRaisesRegex(ValueError,'identity changed'):
                        store.reconstruct('member.bin')
                for child in (self.root/'selected').rglob('*'):
                    if child.is_file():child.unlink()
                for child in (self.root/'selected').iterdir():child.rmdir()
                (self.root/'selected').rmdir()

    def test_final_exact_namespace_and_late_physical_reread_refuse(self):
        with self.fragments() as store:
            store.verify_all({'member.bin'})
        extra=self.root/'selected'/'unexpected'
        extra.write_bytes(b'late')
        with self.assertRaisesRegex(ValueError,'additional'):
            store.final_physical_verify()
        extra.unlink()
        path=self.root/'selected'/store.members['member.bin']['fragments'][0]['path']
        path.write_bytes(path.read_bytes()+b'late')
        with self.assertRaisesRegex(ValueError,'identity changed'):
            store.final_physical_verify()

    def test_concatenation_trailing_truncation_and_declared_bomb_refuse(self):
        base=gzip.compress(b'original bytes',mtime=0)
        for kind,data in [('concatenated',base+gzip.compress(b'other',mtime=0)),
                          ('trailing',base+b'x'),('truncated',base[:-1]),
                          ('bomb',gzip.compress(b'x'*(2<<20),mtime=0))]:
            with self.subTest(kind=kind):
                row={'raw':full_pin(b'original bytes'),'encoded':full_pin(data)}
                budget=r.Budget(r.time.monotonic_ns())
                with self.assertRaises((ValueError,zlib.error)):
                    r.decode_fragment(io.BytesIO(data),row,budget,r.DecodedBudget(budget),lambda raw:None)

    def test_parent_swap_preserves_first_error_and_closes_owned_descriptors(self):
        class First(RuntimeError):
            def add_note(self,_):raise AssertionError('virtual add_note must not run')
        first=First('original source read error')
        outside=self.root/'outside';outside.mkdir();(outside/'keep').write_bytes(b'unchanged')
        fd=os.open(outside/'keep',os.O_RDONLY)
        before=set(os.listdir('/proc/self/fd'))
        try:
            with self.assertRaises(First) as observed:
                with self.fragments() as store:
                    (self.root/'selected').rename(self.root/'owned-original')
                    (self.root/'selected').symlink_to(outside,target_is_directory=True)
                    raise first
            self.assertIs(observed.exception,first)
            self.assertTrue(first.__notes__)
            self.assertEqual(before,set(os.listdir('/proc/self/fd')))
            self.assertEqual(os.read(fd,9),b'unchanged')
            self.assertEqual((outside/'keep').read_bytes(),b'unchanged')
            self.assertEqual(set(os.listdir(outside)),{'keep'})
        finally:os.close(fd)

    def test_original_deadline_applies_inside_fragment_and_decode_loops(self):
        class Expired:
            def remaining(self):raise TimeoutError('same deadline')
        with self.fragments() as store:
            store.budget=Expired()
            with self.assertRaisesRegex(TimeoutError,'same deadline'):
                store.reconstruct('member.bin')
        meter=r.DecodedBudget(Expired())
        with self.assertRaisesRegex(TimeoutError,'same deadline'):meter.add(1)

    def test_final_metadata_encoded_total_and_unknown_namespace_refuse(self):
        roots,_=build_zip(self.archive)
        store,report=self.scan(roots)
        for name in ['original-run.json','original-jobs.json','original-artifact.json','original-commit.json']:
            (self.root/name).write_bytes(b'{}\n')
            (self.root/(name+'.stderr')).write_bytes(b'')
        (self.root/'original.zip.stderr').write_bytes(b'')
        report['commands']=mock_transport_commands(self.root)
        report['status']='COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK';report['error']=None
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(r.final_receipt(helper,self.root,report,store.budget,store))
        self.assertFalse((self.root/'terminal-hold.json').exists())
        with mock.patch.object(r,'MAX_RETAINED_ENCODED',store.encoded):
            with self.assertRaisesRegex(ValueError,'all retained fragments and metadata'):
                r.final_retention_bound(helper,self.root,report,store.budget,store)
        (self.root/'extra.json').write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError,'namespace differs'):
            r.final_retention_bound(helper,self.root,report,store.budget,store)

    def test_late_final_flush_preserves_saved_first_report_and_terminal_hold(self):
        class Late:
            deadline=123;started=0;count=0
            def clock(self):return 1
            def remaining(self):
                self.count+=1
                if self.count==2:raise TimeoutError('late final fragment receipt')
                return 1
        report={'status':'COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK','error':None}
        with mock.patch.object(r,'final_retention_bound',return_value={}),contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(r.final_receipt(helper,self.root,report,Late(),object()))
        self.assertEqual(helper.strict_json((self.root/'report.json').read_bytes()),report)
        self.assertFalse(helper.strict_json((self.root/'terminal-hold.json').read_bytes())['completed_within_budget'])


    def complete_metadata_fixture(self):
        roots, _ = build_zip(self.archive)
        store, report = self.scan(roots)
        for name in ("original-run.json", "original-jobs.json", "original-artifact.json", "original-commit.json"):
            (self.root / name).write_bytes(b'{}\n')
            (self.root / (name + ".stderr")).write_bytes(b'')
        (self.root / "original.zip.stderr").write_bytes(b'')
        report.update(status="COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK", error=None,
                      commands=mock_transport_commands(self.root))
        return store, report

    def test_each_saved_metadata_content_change_refuses_its_original_pin(self):
        store, report = self.complete_metadata_fixture()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(r.final_receipt(helper, self.root, report, store.budget, store))
        saved = helper_pin((self.root / "report.json").read_bytes())
        expected = r.metadata_expectations(report, saved)
        self.assertEqual(len(expected), 12)
        for name in sorted(expected):
            path = self.root / name
            raw = path.read_bytes()
            changed = bytes([raw[0] ^ 1]) + raw[1:] if raw else b'x'
            path.write_bytes(changed)
            try:
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "original bound pin: " + name):
                    r.final_retention_bound(helper, self.root, report, store.budget, store, saved)
            finally:
                path.write_bytes(raw)
        self.assertEqual(len(r.final_retention_bound(
            helper, self.root, report, store.budget, store, saved)["metadata"]), 12)

    def test_missing_or_changed_command_binding_and_saved_report_pin_refuse(self):
        store, report = self.complete_metadata_fixture()
        saved = helper_pin((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
        for index in range(5):
            for field, value in (("argv", ["gh", "api", "repos/unbound/resource"]),
                                 ("returncode", 1), ("reaped", False),
                                 ("stdout", {"bytes": 1, "sha256": "invalid"}),
                                 ("stderr", {"bytes": True, "sha256": "0" * 64})):
                changed = copy.deepcopy(report)
                changed["commands"][index][field] = value
                with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                    r.metadata_expectations(changed, saved)
        for rows in (None, [], report["commands"][:-1], report["commands"] + [report["commands"][0]]):
            changed = copy.deepcopy(report); changed["commands"] = rows
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                r.metadata_expectations(changed, saved)
        changed = dict(saved); changed["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "saved report pin differs"):
            r.metadata_expectations(report, changed)
        for field in ("inventory_report", "fragment_index"):
            changed = copy.deepcopy(report); changed[field]["git_blob"] = "invalid"
            with self.subTest(field=field), self.assertRaises(ValueError):
                r.metadata_expectations(changed, saved)

    def test_api_semantic_raw_must_equal_original_download_stdout(self):
        out = self.root / "api.json"
        original = b'{"verified":true}\n'
        changed = b'{"verified":false}\n'
        commands = []
        def api(path, target, budget, rows):
            target.write_bytes(changed)
            rows.append({"stdout": helper_pin(original)})
            return helper.strict_json(changed)
        with mock.patch.object(helper, "api", side_effect=api):
            with self.assertRaisesRegex(ValueError, "original command stdout"):
                r.bound_api(helper, "fixed-api", out, r.Budget(r.time.monotonic_ns()), commands)

    def test_api_parsed_object_and_command_count_are_bound(self):
        out = self.root / "api.json"
        raw = b'{"verified":true}\n'
        for extra, value, accepted in ((False, {"verified": False}, False),
                                       (True, {"verified": True}, False),
                                       (False, {"verified": True}, True)):
            commands = []
            def api(path, target, budget, rows):
                target.write_bytes(raw)
                rows.append({"stdout": helper_pin(raw)})
                if extra:
                    rows.append({"stdout": helper_pin(raw)})
                return value
            with self.subTest(extra=extra, value=value), mock.patch.object(helper, "api", side_effect=api):
                if accepted:
                    self.assertEqual(r.bound_api(helper, "fixed-api", out,
                        r.Budget(r.time.monotonic_ns()), commands), value)
                else:
                    with self.assertRaises(ValueError):
                        r.bound_api(helper, "fixed-api", out, r.Budget(r.time.monotonic_ns()), commands)

    def test_final_report_content_swap_after_save_keeps_terminal_hold(self):
        store, report = self.complete_metadata_fixture()
        original_durable = helper.durable_json
        original_report_pin = helper_pin((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
        def swapped(path, value):
            saved = original_durable(path, value)
            if path.name == "report.json":
                path.write_bytes(b'{"status":"unverified replacement"}\n')
            return saved
        with mock.patch.object(helper, "durable_json", side_effect=swapped), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(r.final_receipt(helper, self.root, report, store.budget, store))
        terminal = helper.strict_json((self.root / "terminal-hold.json").read_bytes())
        self.assertEqual(terminal["first_report"], original_report_pin)
        self.assertIn("original bound pin: report.json", terminal["terminal_error"]["message"])
        self.assertFalse(terminal["completed_within_budget"])


    def test_original_semantic_api_and_budget_definitions_are_byte_identical(self):
        before=(HERE/'read_fixed_bytes_inventory.py').read_text()
        after=(HERE/'read_fixed_bytes_fragments.py').read_text()
        def definition(text,name):
            node=next(x for x in ast.parse(text).body if isinstance(x,(ast.FunctionDef,ast.ClassDef)) and x.name==name)
            return ''.join(text.splitlines(keepends=True)[node.lineno-1:node.end_lineno])
        for name in ['verify_api','report_domain','Budget','load_helper','read_source','full_hash','read_member']:
            with self.subTest(definition=name):self.assertEqual(definition(before,name),definition(after,name))
        self.assertEqual(r.HELPER,r.pin((HERE/'transport_original_artifact.py').read_bytes()))


if __name__=='__main__':
    unittest.main(verbosity=2)
