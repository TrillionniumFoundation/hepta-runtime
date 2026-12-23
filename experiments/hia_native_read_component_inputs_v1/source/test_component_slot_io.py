"""Inert provenance/filesystem controls; no project producer or native entry."""
from __future__ import annotations
import contextlib, io, json, os, sys, tempfile, time, types, unittest
from pathlib import Path
from unittest import mock
HERE = Path(__file__).absolute().parent
def module(path,name):
    value=types.ModuleType(name);value.__file__=str(path);sys.modules[name]=value
    exec(compile(path.read_bytes(),str(path),"exec",dont_inherit=True),value.__dict__)
    return value
h=module(HERE.parent/"reference/run_original_source_gate.py","slot_io_source")
author=module(HERE/"author_component_slots.py","slot_io_author")

class SlotIOControls(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="slot-inert-io-")
        self.addCleanup(temp.cleanup);self.root=Path(temp.name).resolve();self.sequence=0
    def file(self,value,mode=0o400):
        self.sequence+=1;path=self.root/("input-"+str(self.sequence))
        raw=value if type(value) is bytes else h.pretty(value)
        path.write_bytes(raw);path.chmod(mode);return {"path":str(path),**h.pin(raw)}
    def terminal_fixture(self):
        report=self.file({"inert":"never producer evidence"})
        completion={"status":"PASS","phase":"inventory","report":report["path"],
                    **{k:report[k] for k in ("bytes","sha256")}}
        stdout=(json.dumps(completion,sort_keys=True)+"\n").encode()
        streams={name:{"offset":0,"eof":True,"size":len(raw),"next_offset":len(raw),
                      "text":raw.decode(),"bytes_hex":raw.hex()}
                 for name,raw in (("stdout",stdout),("stderr",b""))}
        state={"state":"succeeded","exit_code":0,"cancelled":False,"timed_out":False,
               "output_complete":True,"output_durable":True,"terminal_publication_confirmed":True,
               "job_id":"inert-selected-job",
               "log_bytes":{n:{"seen":r["size"],"stored":r["size"]} for n,r in streams.items()},
               "log_synced":{n:True for n in streams},"log_truncated":{n:False for n in streams},
               "log_errors":{n:None for n in streams}}
        return report,state,{"job_id":state["job_id"],**streams}
    def terminal(self,report,state,observed,phase="inventory"):
        return author.terminal(h,h.Inputs(),self.file(state),self.file(observed),report,phase)
    def test_exact_terminal_is_bound_to_one_job_and_report(self):
        report,state,observed=self.terminal_fixture()
        self.assertEqual(self.terminal(report,state,observed),state)
    def test_unrelated_job_report_pin_path_and_phase_refuse(self):
        report,state,observed=self.terminal_fixture();observed["job_id"]="another-success"
        with self.assertRaisesRegex(ValueError,"job differ"):self.terminal(report,state,observed)
        for key,value in (("path","/different/REPORT.json"),("bytes",12345),("sha256","f"*64)):
            report,state,observed=self.terminal_fixture();report[key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"not this producer"):
                self.terminal(report,state,observed)
        report,state,observed=self.terminal_fixture()
        with self.assertRaisesRegex(ValueError,"not this producer"):self.terminal(report,state,observed,"install")
    def test_partial_streams_or_terminal_retention_refuse(self):
        for key,value in (("eof",False),("offset",1),("next_offset",1),("text","different"),("bytes_hex","00")):
            report,state,observed=self.terminal_fixture();observed["stdout"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.terminal(report,state,observed)
        for key,value in (("output_complete",False),("output_durable",False),
                          ("terminal_publication_confirmed",False),("cancelled",True),("timed_out",True),("exit_code",1)):
            report,state,observed=self.terminal_fixture();state[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.terminal(report,state,observed)
        report,state,observed=self.terminal_fixture();state["log_bytes"]["stdout"]["stored"]-=1
        with self.assertRaisesRegex(ValueError,"retention differ"):self.terminal(report,state,observed)
    def slot(self,changes=None):
        name="CURRENT_INVENTORY_INPUTS.json";data=self.file({"inert_data":True})
        identity={"commit":"a"*40,"tree":"b"*40};rows={"core":h.pin(b"core"),"runtime":h.pin(b"Runtime")}
        sources={"author_component_slots.py":h.pin(Path(author.__file__).read_bytes()),
                 "component_slot_model.py":h.pin((HERE/"component_slot_model.py").read_bytes())}
        report={"schema":author.SCHEMA,"status":"PASS","kind":"inventory","author_sources":sources,
                "core":h.CORE,"runtime":identity,"source_rows":rows,"complete_source_unchanged":True,
                "evidence_errors":[],"native_executed":False,"project_producer_executed":False,
                "original_native_budgets_changed":False,"whole_worker_release_qualified":False,
                "outputs":{name:data},**{n+"_after":True for n in
                ("independent-inputs","core-source","runtime-source","installed-directories")}}
        report.update(changes or {})
        return author.data_slot(h,h.Inputs(),{"data":data,"author_report":self.file(report)},
                                name,identity,rows,sources)
    def test_prior_slot_requires_same_author_kind_source_and_closure(self):
        self.assertEqual(h.decode(self.slot()[0]),{"inert_data":True})
        for key,value in (("kind","capsule"),("author_sources",{}),("runtime",{}),("core-source_after",False),
                          ("runtime-source_after",False),("installed-directories_after",False),
                          ("evidence_errors",["failure"]),("native_executed",True),
                          ("project_producer_executed",True),("original_native_budgets_changed",True),
                          ("whole_worker_release_qualified",True)):
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,"completed data author"):
                self.slot({key:value})
    def test_fixed_module_bytes_symlink_and_hardlink_refuse(self):
        row=self.file(b"VALUE = 42\n");path=Path(row["path"]);pin={k:row[k] for k in ("bytes","sha256")}
        self.assertEqual(author.fixed_module(path,pin,"inert_fixed").VALUE,42)
        with self.assertRaises(ValueError):author.fixed_module(path,{**pin,"sha256":"f"*64},"inert_wrong")
        link=self.root/"symbolic";link.symlink_to(path)
        with self.assertRaises(OSError):author.fixed_module(link,pin,"inert_symbolic")
        os.link(path,self.root/"hard")
        with self.assertRaises(ValueError):author.fixed_module(path,pin,"inert_hard")
    def test_physical_mode_and_postcapture_mutation_refuse(self):
        row=self.file(b"inert member",0o500);pin={k:row[k] for k in ("bytes","sha256")};captured=h.Inputs()
        self.assertEqual(author.physical(h,captured,row["path"],pin,0o500),b"inert member")
        with self.assertRaisesRegex(ValueError,"mode differs"):author.physical(h,h.Inputs(),row["path"],pin,0o400)
        path=Path(row["path"]);path.chmod(0o600);path.write_bytes(b"changed")
        with self.assertRaises(ValueError):captured.recheck()
    def test_uninstalled_cost_flat_accepts_actual_private_or_readable_data(self):
        for mode in (0o600,0o644):
            with self.subTest(mode=oct(mode)):
                row=self.file(b"inert uninstalled compiler output",mode)
                pin={k:row[k] for k in ("bytes","sha256")};captured=h.Inputs()
                self.assertEqual(author.uninstalled_cost_flat(captured,row["path"],pin),
                                 b"inert uninstalled compiler output")
                captured.recheck()
                # Accepting this data source does not relax installed-file modes.
                with self.assertRaisesRegex(ValueError,"mode differs"):
                    author.physical(h,h.Inputs(),row["path"],pin,0o400)
    def test_uninstalled_cost_flat_refuses_other_modes_and_later_mode_change(self):
        for mode in (0o400,0o444,0o620,0o660,0o664,0o666,0o700,0o744,0o755,0o2600,0o4600):
            with self.subTest(mode=oct(mode)):
                row=self.file(b"inert uninstalled compiler output",mode)
                with self.assertRaisesRegex(ValueError,"mode differs"):
                    author.uninstalled_cost_flat(h.Inputs(),row["path"])
        row=self.file(b"inert uninstalled compiler output",0o600);captured=h.Inputs()
        author.uninstalled_cost_flat(captured,row["path"])
        Path(row["path"]).chmod(0o644)
        with self.assertRaises(ValueError):captured.recheck()
    def final_fixture(self):
        rows={};roots={}
        for name in ("core","runtime"):
            root=self.root/name;root.mkdir();raw=("inert "+name).encode();path=root/"only.py"
            path.write_bytes(raw);path.chmod(0o644);roots[name]=root
            rows[name]={path.name:{**h.pin(raw),"mode":"100644","blob":h.blob(raw)}}
        before={n:h.snapshot(roots[n],rows[n]) for n in roots};out=self.root/"output";out.mkdir(mode=0o700)
        report={"schema":"inert-finalization","status":"PASS","evidence_errors":[]}
        inputs=h.Inputs();row=self.file(b"independent inert input");inputs.read(row["path"])
        return inputs,out,report,before,roots,rows,row
    def finalize(self,f,primary=None,directories=()):
        inputs,out,report,before,roots,rows,_row=f
        with contextlib.redirect_stdout(io.StringIO()):
            author.finalize(h,inputs,out,report,before,roots["core"],roots["runtime"],
                            rows["core"],rows["runtime"],time.monotonic_ns(),primary,directories)
    def test_final_source_closure_ignores_read_atime(self):
        f=self.final_fixture();directory=self.root/"installed";directory.mkdir(mode=0o500)
        original=directory.stat();os.utime(directory,ns=(1,original.st_mtime_ns))
        before=h.stamp(directory.stat());names=sorted(p.name for p in directory.iterdir())
        self.assertEqual(h.stamp(directory.stat()),before)
        self.finalize(f,directories=[(directory,(before,names))])
        result=h.decode((f[1]/"REPORT.json").read_bytes())
        self.assertEqual(result["status"],"PASS");self.assertTrue(result["complete_source_unchanged"])
        self.assertTrue(all(result[n+"_after"] for n in
                            ("independent-inputs","core-source","runtime-source","installed-directories")))
    def test_primary_failure_survives_source_input_directory_and_evidence_errors(self):
        f=self.final_fixture();primary=RuntimeError("original producer failure");f[2]["status"]="FAIL"
        path=Path(f[-1]["path"]);path.chmod(0o600);path.write_bytes(b"changed after capture")
        (f[4]["runtime"]/"only.py").write_bytes(b"changed source")
        directory=self.root/"installed";directory.mkdir(mode=0o700)
        original=(h.stamp(directory.stat()),[]);(directory/"extra").write_bytes(b"unexpected member")
        original_save=h.save
        def save(path,raw):
            if path.name=="SOURCE_AFTER.json":raise OSError("inert evidence storage failure")
            return original_save(path,raw)
        with mock.patch.object(h,"save",save),self.assertRaises(RuntimeError) as raised:
            self.finalize(f,primary,directories=[(directory,original)])
        self.assertIs(raised.exception,primary)
        result=h.decode((f[1]/"REPORT.json").read_bytes())
        self.assertEqual(result["status"],"FAIL");self.assertFalse(result["complete_source_unchanged"])
        self.assertFalse(result["independent-inputs_after"]);self.assertFalse(result["runtime-source_after"])
        self.assertFalse(result["installed-directories_after"]);self.assertGreaterEqual(len(primary.__notes__),4)

if __name__=="__main__":unittest.main(verbosity=2)
