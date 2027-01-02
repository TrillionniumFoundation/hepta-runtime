"""Actual-file controls for issued source-byte witnesses; no native qualification."""
from __future__ import annotations
import gc,hashlib,json,os,pathlib,select,signal,stat,sys,tempfile,time,types,unittest,weakref
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[2]
_inverse_path=pathlib.Path(__file__).resolve().parent/'source_inverse.py'
_inverse=types.ModuleType('_issued_source_digest_inverse');_inverse.__file__=str(_inverse_path)
exec(compile(_inverse_path.read_bytes(),str(_inverse_path),'exec',dont_inherit=True),_inverse.__dict__)
def module(folder,name,token):
    paths={'public_hia_service_compiler.py':'scripts/public_hia_service_compiler.py',
           'public_current_member_compiler.py':'scripts/public_current_member_compiler.py',
           'current_consumer_admission.py':'scripts/service_current_g3/current_consumer_admission.py'}
    if folder not in ('original','candidate') or name not in paths:
        raise ValueError('fixed source witness control input required')
    relative=paths[name];p=ROOT/relative;raw=p.read_bytes()
    if folder=='original':raw=_inverse.restore(relative,raw)
    m=types.ModuleType(token);m.__file__=str(p);sys.modules[token]=m
    exec(compile(raw,str(p),"exec",dont_inherit=True),m.__dict__);return m
OLD=module("original","public_hia_service_compiler.py","h23_old_core")
NEW=module("candidate","public_hia_service_compiler.py","h23_new_core")
OR=module("original","public_current_member_compiler.py","h23_old_runtime")
NR=module("candidate","public_current_member_compiler.py","h23_new_runtime")
AD=module("candidate","current_consumer_admission.py","h23_new_admission")
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest().encode()
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def outcome(fn):
    try:return ("returned",fn())
    except BaseException as e:return (type(e).__name__,str(e))
class Controls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="h23-digest-")
        self.root=pathlib.Path(self.temp.name)
        self.raw=b"fresh source\n"*4096
        self.files={"a.py":self.raw,"b.py":b"second source\n"*21,"binding.json":b'{"schema":"fixture"}\n'}
        for name,raw in self.files.items():self.put(name,raw)
        self.rows=tuple(b"100644 blob "+blob(raw)+b"\t"+name.encode() for name,raw in self.files.items())
        self.runtime_rows=tuple((name,b"100644",blob(raw)) for name,raw in self.files.items())
        self.bindings={name:pin(raw) for name,raw in self.files.items() if name!="binding.json"}
        self.initialize()
    def tearDown(self):self.temp.cleanup()
    def put(self,name,raw):
        p=self.root/name
        if p.exists() or p.is_symlink():p.unlink()
        p.write_bytes(raw);p.chmod(0o644)
    def initialize(self,legacy=False):
        cb=NEW.source_reader_binding();rb=NR.runtime_source_reader_binding()
        if legacy:cb=cb[:4];rb=rb[:4]
        AD._initialize_complete_reads((),(self.root,NEW.read_source_member,cb),os.getppid(),(),
            [(self.root,NR.read_runtime_source_member,rb,"binding.json",len(self.files["binding.json"]))])
    def core(self,mod=NEW,*,witness=None,name="a.py",row=None):
        raw=self.files[name];row=row if row is not None else b"100644 blob "+blob(raw)+b"\t"+name.encode()
        kw={} if witness is None or mod is OLD else {"_byte_witness":witness}
        return mod.read_source_member(self.root,row,"kind","source:"+ "",**kw)
    def runtime(self,mod=NR,*,witness=None,name="a.py",mode=b"100644",bindings=None):
        raw=self.files[name];kw={} if witness is None or mod is OR else {"_byte_witness":witness}
        return mod.read_runtime_source_member(self.root,name,mode,blob(raw),
            self.bindings if bindings is None else bindings,"binding.json",**kw)
    def warm_core(self):return AD._read_complete_sources(self.rows,"kind","source:")
    def warm_runtime(self):return AD._read_complete_runtime_sources(0,self.runtime_rows,self.bindings,"binding.json")
    def hash_counter(self,mod):
        counts={"sha1":0,"sha256":0}
        def one(name):
            def f(*a,**kw):counts[name]+=1;return getattr(hashlib,name)(*a,**kw)
            return f
        return counts,patch.object(mod,"hashlib",types.SimpleNamespace(sha1=one("sha1"),sha256=one("sha256")))
    def test_core_warm_reads_all_bytes_with_no_repeated_digest(self):
        expected=tuple(OLD.read_source_member(self.root,row,"kind","source:") for row in self.rows)
        self.assertEqual(self.warm_core(),expected)
        seen=[];read=NEW.read_regular
        def record(path):raw=read(path);seen.append((path.name,len(raw)));return raw
        counts,context=self.hash_counter(NEW)
        with context,patch.object(NEW,"read_regular",record):
            self.assertEqual(self.warm_core(),expected)
        self.assertEqual(seen,[(n,len(r)) for n,r in self.files.items()])
        self.assertEqual(counts,{"sha1":0,"sha256":0})
    def test_runtime_warm_reads_all_bytes_with_no_repeated_digest(self):
        expected=(0,3,sum(map(len,self.files.values())))
        self.assertEqual(self.warm_runtime(),expected)
        seen=[];read=NR.read
        def record(path):raw=read(path);seen.append((path.name,len(raw)));return raw
        counts,context=self.hash_counter(NR)
        with context,patch.object(NR,"read",record):
            AD._READ_RUNTIME_INPUTS=(self.root,NR.read_runtime_source_member,NR.runtime_source_reader_binding(),"binding.json",len(self.files["binding.json"]))
            self.assertEqual(self.warm_runtime(),expected)
        self.assertEqual(seen,[(n,len(r)) for n,r in self.files.items()])
        self.assertEqual(counts,{"sha1":0,"sha256":0})
    def test_changed_core_bytes_take_original_hash_refusal(self):
        w=NEW.source_byte_witness(self.raw);self.put("a.py",b"X"+self.raw[1:])
        counts,context=self.hash_counter(NEW)
        with context:actual=outcome(lambda:self.core(witness=w))
        self.assertEqual(actual,outcome(lambda:self.core(OLD)))
        self.assertEqual(actual,("ValueError","source:a.py"))
        self.assertEqual(counts,{"sha1":1,"sha256":0})
    def test_changed_runtime_bytes_take_original_hash_refusal(self):
        w=NR.source_byte_witness(self.raw);self.put("a.py",b"X"+self.raw[1:])
        counts,context=self.hash_counter(NR)
        with context:actual=outcome(lambda:self.runtime(witness=w))
        self.assertEqual(actual,outcome(lambda:self.runtime(OR)))
        self.assertEqual(counts,{"sha1":1,"sha256":0})
    def test_core_cached_mode_change_still_refuses(self):
        w=NEW.source_byte_witness(self.raw);(self.root/"a.py").chmod(0o755)
        self.assertEqual(outcome(lambda:self.core(witness=w)),outcome(lambda:self.core(OLD)))
        self.assertEqual(outcome(lambda:self.core(witness=w)),("ValueError","source:a.py"))
    def test_runtime_mode_refusal_precedes_bad_witness(self):
        w=object.__new__(NR.SourceByteWitness);(self.root/"a.py").chmod(0o755)
        self.assertEqual(outcome(lambda:self.runtime(witness=w)),outcome(lambda:self.runtime(OR)))
        self.assertEqual(outcome(lambda:self.runtime(witness=w))[1],"Runtime physical source differs from Git: a.py")
    def test_core_kind_refusal_precedes_bad_witness(self):
        w=object.__new__(NEW.SourceByteWitness)
        row=b"100644 tree "+blob(self.raw)+b"\ta.py"
        self.assertEqual(outcome(lambda:self.core(witness=w,row=row)),outcome(lambda:self.core(OLD,row=row)))
        self.assertEqual(outcome(lambda:self.core(witness=w,row=row)),("ValueError","kind"))
    def test_runtime_current_binding_pin_is_not_cached(self):
        w=NR.source_byte_witness(self.raw);bad={**self.bindings,"a.py":{**pin(self.raw),"sha256":"0"*64}}
        self.assertEqual(outcome(lambda:self.runtime(witness=w,bindings=bad)),
                         outcome(lambda:self.runtime(OR,bindings=bad)))
        self.assertEqual(outcome(lambda:self.runtime(witness=w,bindings=bad))[1],"complete Runtime source binding differs: a.py")
    def test_binding_file_still_checks_complete_git_bytes(self):
        w=NR.source_byte_witness(self.files["binding.json"])
        self.assertEqual(self.runtime(witness=w,name="binding.json"),len(self.files["binding.json"]))
        self.put("binding.json",b"X"+self.files["binding.json"][1:])
        self.assertEqual(outcome(lambda:self.runtime(witness=w,name="binding.json")),
                         outcome(lambda:self.runtime(OR,name="binding.json")))
    def test_same_bytes_from_other_domain_cannot_supply_witness(self):
        with self.assertRaisesRegex(ValueError,"immutable source byte witness changed"):
            self.runtime(witness=NEW.source_byte_witness(self.raw))
        with self.assertRaisesRegex(ValueError,"immutable source byte witness changed"):
            self.core(witness=NR.source_byte_witness(self.raw))
    def test_equal_mutable_witness_raw_rebind_rejected(self):
        for mod in (NEW,NR):
            w=mod.source_byte_witness(self.raw)
            with self.assertRaises(TypeError):w[1]=bytearray(self.raw)
            with self.assertRaises(AttributeError):w._values=(os.getpid(),bytearray(self.raw),blob(self.raw).decode(),pin(self.raw)["sha256"])
            w=(os.getpid(),bytearray(self.raw),blob(self.raw).decode(),pin(self.raw)["sha256"])
            with self.assertRaisesRegex(ValueError,"immutable source byte witness changed"):
                mod.source_byte_match(w,self.raw)
    def test_equal_immutable_tuple_rebind_rejected(self):
        for mod in (NEW,NR):
            w=mod.source_byte_witness(self.raw)
            w=(os.getpid(),self.raw,blob(self.raw).decode(),pin(self.raw)["sha256"])
            with self.assertRaisesRegex(ValueError,"immutable source byte witness changed"):
                mod.source_byte_match(w,self.raw)
    def test_factory_refuses_mutable_raw(self):
        for mod in (NEW,NR):
            with self.assertRaisesRegex(ValueError,"immutable source bytes required"):
                mod.source_byte_witness(bytearray(self.raw))
    def test_reinitialization_does_not_retain_prior_process_context(self):
        self.warm_core();self.warm_runtime()
        oldc,oldr=AD._READ_SOURCE_WITNESSES,AD._READ_RUNTIME_WITNESSES
        self.initialize()
        self.assertIsNot(AD._READ_SOURCE_WITNESSES,oldc);self.assertIsNot(AD._READ_RUNTIME_WITNESSES,oldr)
        self.assertEqual(AD._READ_SOURCE_WITNESSES.items,{})
        self.assertEqual(AD._READ_RUNTIME_WITNESSES.items,{})
    def test_witness_rejects_actual_different_pid(self):
        witness=NEW.source_byte_witness(self.raw);read_fd,write_fd=os.pipe();pid=os.fork()
        if pid==0:
            os.close(read_fd)
            try:
                value=outcome(lambda:NEW.source_byte_match(witness,self.raw));os.write(write_fd,json.dumps(value).encode())
            finally:os._exit(0)
        os.close(write_fd);reaped=False
        try:
            self.assertTrue(select.select([read_fd],[],[],2)[0])
            raw=os.read(read_fd,65536);who,status=os.waitpid(pid,0);reaped=True
            self.assertEqual(who,pid);self.assertEqual(status,0)
            value=json.loads(raw);self.assertEqual(value[0],"ValueError")
            self.assertIn("immutable source byte witness changed",value[1])
            with self.assertRaises(ChildProcessError):os.waitpid(pid,os.WNOHANG)
        finally:
            os.close(read_fd)
            if not reaped:
                try:os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:pass
                os.waitpid(pid,0)
    def test_repeated_rows_are_repeated_full_reads(self):
        self.warm_core();rows=(self.rows[0],self.rows[1],self.rows[0])
        seen=[];read=NEW.read_regular
        def record(path):raw=read(path);seen.append(path.name);return raw
        with patch.object(NEW,"read_regular",record):
            result=AD._read_complete_sources(rows,"kind","source:")
        self.assertEqual([x[0] for x in result],["a.py","b.py","a.py"])
        self.assertEqual(seen,["a.py","b.py","a.py"])
    def test_first_changed_core_file_precedes_later_witness_error(self):
        self.warm_core();w=AD._READ_SOURCE_WITNESSES.items[self.rows[1]]
        AD._READ_SOURCE_WITNESSES.items[self.rows[1]]=object.__new__(type(w));self.put("a.py",b"X"+self.raw[1:])
        self.assertEqual(outcome(self.warm_core),("ValueError","source:a.py"))
    def test_first_changed_runtime_file_precedes_later_witness_error(self):
        self.warm_runtime();key=(*self.runtime_rows[1],"binding.json")
        w=AD._READ_RUNTIME_WITNESSES.items[key];AD._READ_RUNTIME_WITNESSES.items[key]=object.__new__(type(w))
        self.put("a.py",b"X"+self.raw[1:])
        self.assertEqual(outcome(self.warm_runtime),("ValueError","Runtime physical source differs from Git: a.py"))
    def test_bounded_byte_accounting_keeps_original_hash_path(self):
        cache=AD._READ_SOURCE_WITNESSES
        cache.used=256<<20;cache._used_bound=cache.used
        counts,context=self.hash_counter(NEW)
        with context:
            self.warm_core();self.warm_core()
        self.assertEqual(cache.items,{})
        self.assertEqual(counts,{"sha1":6,"sha256":6})
    def test_bounded_entry_count_keeps_original_hash_path(self):
        cache=AD._READ_SOURCE_WITNESSES
        w=NEW.source_byte_witness(b"")
        cache.items.update((("filled",i),w) for i in range(32768))
        before=len(cache.items)
        self.warm_core()
        self.assertEqual(len(cache.items),before)
        self.assertTrue(all(row not in cache.items for row in self.rows))
    def test_legacy_four_bindings_preserve_original_worker(self):
        self.initialize(legacy=True)
        expected=tuple(OLD.read_source_member(self.root,row,"kind","source:") for row in self.rows)
        self.assertEqual(self.warm_core(),expected)
        self.assertEqual(self.warm_runtime(),(0,3,sum(map(len,self.files.values()))))
        self.assertEqual(AD._READ_SOURCE_WITNESSES.items,{})
        self.assertEqual(AD._READ_RUNTIME_WITNESSES.items,{})
    def test_runtime_factory_code_binding_change_refused(self):
        NR.source_byte_witness_saved=NR.source_byte_witness
        try:
            NR.source_byte_witness=lambda raw:None
            self.assertEqual(outcome(self.warm_runtime),("ValueError","complete Runtime source reader execution changed"))
        finally:
            NR.source_byte_witness=NR.source_byte_witness_saved
            del NR.source_byte_witness_saved
    def test_cache_hits_keep_symlink_and_hardlink_refusals(self):
        for mod,original,call in ((NEW,OLD,self.core),(NR,OR,self.runtime)):
            for kind in ("symlink","hardlink"):
                self.put("a.py",self.raw);w=mod.source_byte_witness(self.raw)
                other=self.root/"other"
                if other.exists():other.unlink()
                if kind=="symlink":
                    other.write_bytes(self.raw);(self.root/"a.py").unlink();(self.root/"a.py").symlink_to(other)
                else:os.link(self.root/"a.py",other)
                actual=outcome(lambda:call(mod,witness=w));expected=outcome(lambda:call(original))
                self.assertEqual(actual,expected);self.assertEqual(actual[0],"ValueError")
                (self.root/"a.py").unlink();other.unlink()
        self.put("a.py",self.raw)
    def test_cache_hit_raced_fifo_does_not_wait_for_writer(self):
        for mod,original,call in ((NEW,OLD,self.core),(NR,OR,self.runtime)):
            results=[]
            for selected in (original,mod):
                self.put("a.py",self.raw);w=mod.source_byte_witness(self.raw);real_open=os.open
                def raced(path,flags,*a,**kw):
                    p=pathlib.Path(path);p.unlink();os.mkfifo(p,0o600)
                    return real_open(path,flags,*a,**kw)
                started=time.monotonic()
                with patch.object(os,"open",raced):
                    result=outcome(lambda:call(selected,witness=w))
                self.assertLess(time.monotonic()-started,2)
                results.append(result);(self.root/"a.py").unlink()
            self.assertEqual(results[0],results[1]);self.assertEqual(results[0][0],"ValueError")
        self.put("a.py",self.raw)
    def test_cache_hit_detects_growth_during_full_read(self):
        for mod,original,call in ((NEW,OLD,self.core),(NR,OR,self.runtime)):
            results=[]
            for selected in (original,mod):
                self.put("a.py",self.raw);w=mod.source_byte_witness(self.raw);real_read=os.read;changed=False
                def growing(fd,n):
                    nonlocal changed
                    data=real_read(fd,n)
                    if not changed:
                        changed=True
                        with (self.root/"a.py").open("ab") as out:out.write(b"!")
                    return data
                with patch.object(os,"read",growing):
                    results.append(outcome(lambda:call(selected,witness=w)))
            self.assertEqual(results[0],results[1]);self.assertEqual(results[0][0],"ValueError")
        self.put("a.py",self.raw)
    def test_results_do_not_send_source_raw_over_ipc(self):
        c=self.warm_core();r=self.warm_runtime()
        self.assertEqual(len(c),3);self.assertTrue(all(len(row)==2 for row in c))
        json.dumps(c);json.dumps(r)
        self.assertEqual(r,(0,3,sum(map(len,self.files.values()))))
    def test_unissued_same_type_cannot_claim_original_digests(self):
        changed=b"X"+self.raw[1:]
        for mod,original,call,read_name in ((NEW,OLD,self.core,"read_regular"),(NR,OR,self.runtime,"read")):
            self.put("a.py",changed)
            w=object.__new__(mod.SourceByteWitness)
            with self.assertRaises(TypeError):
                tuple.__new__(mod.SourceByteWitness,(os.getpid(),changed,blob(self.raw).decode(),pin(self.raw)["sha256"]))
            with self.assertRaises(AttributeError):
                w._values=(os.getpid(),changed,blob(self.raw).decode(),pin(self.raw)["sha256"])
            seen=[];read=getattr(mod,read_name)
            def record(path):raw=read(path);seen.append(raw);return raw
            with patch.object(mod,read_name,record):actual=outcome(lambda:call(mod,witness=w))
            self.assertEqual(seen,[changed])
            self.assertEqual(actual,("ValueError","original process-owned immutable source byte witness changed"))
            self.assertEqual(outcome(lambda:call(original))[0],"ValueError")
        self.put("a.py",self.raw)
    def test_issued_changed_bytes_cannot_claim_original_pins(self):
        changed=b"X"+self.raw[1:]
        for mod,original,call in ((NEW,OLD,self.core),(NR,OR,self.runtime)):
            self.put("a.py",changed);w=mod.source_byte_witness(changed)
            self.assertEqual(mod.source_byte_match(w,changed),(blob(changed).decode(),pin(changed)["sha256"]))
            self.assertNotEqual(mod.source_byte_match(w,changed),(blob(self.raw).decode(),pin(self.raw)["sha256"]))
            self.assertEqual(outcome(lambda:call(mod,witness=w)),outcome(lambda:call(original)))
            self.assertEqual(outcome(lambda:call(mod,witness=w))[0],"ValueError")
        self.put("a.py",self.raw)
    def test_cache_release_drops_issued_byte_records(self):
        self.warm_core();self.warm_runtime()
        refs=[weakref.ref(item)for cache in (AD._READ_SOURCE_WITNESSES,AD._READ_RUNTIME_WITNESSES)
              for item in cache.items.values()]
        self.assertEqual(len(refs),6);self.assertTrue(all(ref() is not None for ref in refs))
        self.initialize();gc.collect()
        self.assertTrue(all(ref() is None for ref in refs))
if __name__=="__main__":
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Controls))
    raise SystemExit(0 if result.testsRun==29 and result.wasSuccessful() and not (
        result.skipped or result.expectedFailures or result.unexpectedSuccesses) else 1)
