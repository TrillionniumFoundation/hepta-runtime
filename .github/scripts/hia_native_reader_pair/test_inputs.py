"""Source-only controls for exact current inputs, full ZIPs and original Owner cleanup.

Synthetic API/Git authority and the tiny restore program are explicit fixtures.
Real children, pidfds, raw streams, ZIP bytes/CRC and filesystem identities run.
No downloaded program, native producer, original collector or 900 gate executes.
"""
from pathlib import Path
import base64,copy,errno,hashlib,importlib.util,io,json,os,signal,stat,sys,tempfile,time,types,unittest,zipfile
from unittest.mock import patch
ROOT=Path(__file__).absolute().parent
sys.path.insert(0,str(ROOT))
import inputs
import parallel_reader as readers
import gate_contract as contract
import artifact_transport as transport
spec=importlib.util.spec_from_file_location("fixed_source_pair_owner_loader",ROOT.parent/"hia_native_prepare_source_pair.py")
pair=importlib.util.module_from_spec(spec);spec.loader.exec_module(pair)
OWNER_PATH=ROOT.parent/"hia_native_prepare.py";OWNER_RAW=OWNER_PATH.read_bytes()
_owner_fixture,_=pair.load_owner(OWNER_RAW,OWNER_PATH)
readers.original_owner(_owner_fixture.Owner,OWNER_RAW,expected_owner=readers.pin(OWNER_RAW))
EVIDENCE=Path(os.environ["HIA_INPUT_CONTROLS_EVIDENCE"]).absolute()
EVIDENCE.mkdir(mode=0o700)
SCOPE={"runtime":"1"*40,"compiler":"d3e2c90173cf733e42b299d0c4274df4b593a12f","invocation":"101-1","prepared_sha256":"3"*64}
ENV={"GITHUB_REPOSITORY":contract.REPOSITORY,"GITHUB_JOB":"native_collect","GITHUB_RUN_ID":"101",
     "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"4"*40,"RUNNER_NAME":"synthetic-input-source-control",
     "HIA_READER_PREPARED_SOURCE_SHA256":"5"*64}
CONTEXT=contract.context(ENV)
def save(path,value):
 raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
 with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return readers.pin(raw)
def archive_bytes(value=b"complete original fixture payload\n"):
 target=io.BytesIO()
 with zipfile.ZipFile(target,"w",compression=zipfile.ZIP_STORED) as zipped:
  zipped.writestr("payload/complete.txt",value)
 return target.getvalue()
class InputControls(unittest.TestCase):
 def setUp(self):
  self.root=Path(tempfile.mkdtemp(prefix=self._testMethodName+"-",dir=EVIDENCE))
  self.workspace=self.root/"workspace";self.workspace.mkdir()
  self.temporary=self.root/"temporary";self.temporary.mkdir()
  self.stage=readers.Directory(self.root/"stage",create=True)
  self.module,self.owner_identity=pair.load_owner(OWNER_RAW,OWNER_PATH)
  self.pool=None
 def tearDown(self):
  if self.pool is not None:
   try:
    if self.pool.cleanup_result is None:self.pool.cleanup()
    if not self.pool.closed:
     result={"owner":self.owner_identity,"rows":self.pool.rows,"cleanup":self.pool.cleanup_result,
       "events":self.pool.owner.events,"streams":inputs.complete_streams(self.pool)}
     save(self.root/"pool.json",result)
   finally:self.pool.close()
  self.stage.close()
 def make_pool(self,seconds=20):
  self.pool=inputs.Pool(self.module,self.stage,self.workspace,time.monotonic()+seconds,readers)
  return self.pool
 def assert_reaped(self,pool):
  result=pool.cleanup()
  self.assertTrue(result["complete"]);self.assertTrue(result["observed_echild"])
  self.assertEqual(result["remaining_children"],[]);self.assertEqual(result["errors"],[])
  for row in pool.rows:
   if row["pid"] is not None:
    self.assertIsNotNone(row["start_ticks"])
    self.assertNotIn(row["pid"],self.module.proc_table())
    with self.assertRaises(ProcessLookupError):os.killpg(row["pid"],0)
  return result
 def fixture_api(self):
  planned=inputs.artifact_plan(SCOPE,self.temporary)
  rows=[]
  for index,item in enumerate(planned):
   raw=archive_bytes(("complete-"+item["key"]+"\n").encode())
   rows.append({**item,"raw":raw,"api":{"id":1200+index,"name":item["name"],"size_in_bytes":len(raw),
    "digest":"sha256:"+hashlib.sha256(raw).hexdigest(),"expired":False,
    "workflow_run":{"id":101,"head_sha":"4"*40}}})
  run={"id":101,"run_attempt":1,"head_sha":"4"*40,"repository":{"full_name":contract.REPOSITORY},
       "status":"in_progress","conclusion":None}
  listing={"total_count":len(rows),"artifacts":[r["api"] for r in rows]}
  return planned,rows,run,listing
 def test_exact_sixteen_original_names_and_disjoint_destinations(self):
  planned=inputs.artifact_plan(SCOPE,self.temporary)
  self.assertEqual(len(planned),16)
  self.assertEqual([r["key"] for r in planned],["prepared-source","build","toolchain"]+
    ["shard-"+g for g in inputs.GROUPS]+["owner-view","owner-system"])
  self.assertEqual(planned[0]["output"],str(self.temporary/"hia-native-prepared-source"))
  self.assertEqual(planned[1]["output"],str(self.temporary/"hia-runtime-native"))
  for row in planned[3:14]:
   self.assertEqual(Path(row["output"]).parent,self.temporary/"hia-native-shards")
   self.assertEqual(Path(row["output"]).name,row["name"])
 def test_current_run_attempt_head_and_artifact_complete_binding(self):
  planned,rows,run,listing=self.fixture_api()
  actual=inputs.bind_artifacts(run,listing,SCOPE,CONTEXT,planned)
  self.assertEqual(len(actual),16)
  for result,source in zip(actual,rows):
   self.assertEqual(result["id"],source["api"]["id"])
   self.assertEqual(result["bytes"],len(source["raw"]))
   self.assertEqual(result["sha256"],hashlib.sha256(source["raw"]).hexdigest())
 def test_api_identity_boolean_duplicate_partial_and_changed_digest_refuse(self):
  planned,rows,run,listing=self.fixture_api()
  changes=[
   ("run-id",lambda r,l:r.update(id=True)),
   ("attempt-bool",lambda r,l:r.update(run_attempt=True)),
   ("head",lambda r,l:r.update(head_sha="6"*40)),
   ("attempt",lambda r,l:r.update(run_attempt=2)),
   ("count",lambda r,l:l.update(total_count=17)),
   ("duplicate",lambda r,l:l["artifacts"].append(l["artifacts"][0])),
   ("expired",lambda r,l:l["artifacts"][0].update(expired=True)),
   ("digest",lambda r,l:l["artifacts"][0].update(digest="sha256:invalid")),
   ("size-bool",lambda r,l:l["artifacts"][0].update(size_in_bytes=True)),
   ("artifact-run-bool",lambda r,l:l["artifacts"][0]["workflow_run"].update(id=True)),
   ("extra-shard",lambda r,l:l["artifacts"][3].update(name=l["artifacts"][3]["name"]+"-foreign"))]
  for label,change in changes:
   with self.subTest(label=label):
    r,l=copy.deepcopy(run),copy.deepcopy(listing);change(r,l)
    with self.assertRaises(ValueError):inputs.bind_artifacts(r,l,SCOPE,CONTEXT,planned)
 def test_original_restore_argument_words_and_source_pin_remain_exact(self):
  actual=inputs.restore_arguments(self.workspace,self.temporary,SCOPE,ENV)
  self.assertEqual(actual,["python3","-I","-B","runtime/.github/scripts/hia_native_prepare_transport.py","restore",
   "--source",str(self.workspace/"runtime"),"--output",str(self.temporary/"hia-historical-public58"),
   "--artifact",str(self.temporary/"hia-native-prepared-source"),"--invocation","101-1",
   "--expected-sha256","5"*64,"--prepared-sha256","3"*64])
  with self.assertRaises(ValueError):inputs.restore_arguments(self.workspace,self.temporary,SCOPE,{})
 def test_real_download_children_overlap_and_all_raw_streams_are_preserved(self):
  pool=self.make_pool();started=time.monotonic()
  command=[sys.executable,"-I","-B","-c","import sys,time;print('complete-stream',flush=True);time.sleep(.15);print('complete-error-stream',file=sys.stderr)"]
  pool.launch("download-a",command);pool.launch("download-b",command)
  pool.wait("download-a");pool.wait("download-b");self.assert_reaped(pool)
  self.assertLess(max(r["started_at_ns"] for r in pool.rows),min(r["finished_at_ns"] for r in pool.rows))
  streams=inputs.complete_streams(pool)
  self.assertEqual(streams["download-a.stdout"]["sha256"],hashlib.sha256(b"complete-stream\n").hexdigest())
  self.assertEqual(streams["download-b.stderr"]["sha256"],hashlib.sha256(b"complete-error-stream\n").hexdigest())
  self.assertLess(time.monotonic()-started,5)
 def test_download_failure_reaps_live_companion_and_preserves_exit_code(self):
  pool=self.make_pool()
  pool.launch("long",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
  pool.launch("download-failed",[sys.executable,"-I","-B","-c","import sys;print('original-failure',file=sys.stderr);sys.exit(17)"])
  with self.assertRaises(inputs.ChildFailure) as caught:pool.wait("download-failed")
  self.assertEqual(caught.exception.row["name"],"download-failed")
  self.assertEqual(caught.exception.row["returncode"],17)
  self.assert_reaped(pool)
  self.assertEqual((self.stage.path/"download-failed.stderr").read_bytes(),b"original-failure\n")
 def test_restore_failure_does_not_create_a_fresh_owner_or_allow_continuation(self):
  pool=self.make_pool();deadline=pool.deadline
  pool.launch("restore-prepared-source",[sys.executable,"-I","-B","-c","import sys;sys.exit(19)"])
  with self.assertRaises(inputs.ChildFailure) as caught:pool.wait("restore-prepared-source")
  self.assertEqual(caught.exception.row["returncode"],19)
  self.assertEqual(pool.deadline,deadline);self.assert_reaped(pool)
 def test_already_exhausted_clock_does_not_launch_or_reset(self):
  pool=self.make_pool(seconds=2.9);deadline=pool.deadline
  with self.assertRaisesRegex(ValueError,"remaining input/cleanup"):pool.launch("forbidden",[sys.executable,"-c","pass"])
  self.assertEqual(pool.rows,[]);self.assertEqual(pool.deadline,deadline);self.assert_reaped(pool)
 def test_live_restore_expiry_uses_same_deadline_and_single_cleanup(self):
  pool=self.make_pool(seconds=3.15);deadline=pool.deadline
  pool.launch("restore-prepared-source",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
  with self.assertRaisesRegex(ValueError,"remaining input/cleanup"):pool.wait("restore-prepared-source")
  self.assertEqual(pool.deadline,deadline);self.assert_reaped(pool)
  self.assertLess(time.monotonic(),deadline)
  with self.assertRaisesRegex(ValueError,"single-use"):pool.cleanup()
 def test_pidfd_open_failure_keeps_real_registered_child_and_first_exception(self):
  pool=self.make_pool()
  first=OSError(errno.EMFILE,"first original pidfd failure")
  with patch.object(os,"pidfd_open",side_effect=first):
   with self.assertRaises(OSError) as caught:pool.launch("pidfd-failed",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
  self.assertIs(caught.exception,first);self.assertEqual(len(pool.owner.processes),1)
  self.assertEqual(len(pool.rows),1);self.assertIsNotNone(pool.rows[0]["pid"])
  self.assertTrue((self.stage.path/"pidfd-failed.stdout").exists())
  self.assertTrue((self.stage.path/"pidfd-failed.stderr").exists());self.assert_reaped(pool)
 def test_stream_open_failure_keeps_original_exception_and_real_child(self):
  pool=self.make_pool();original_open=os.open;first=OSError(errno.EACCES,"first held stream failure")
  def fail(path,flags,*args,**kwargs):
   if path=="stream-failed.stdout":raise first
   return original_open(path,flags,*args,**kwargs)
  with patch.object(os,"open",side_effect=fail):
   with self.assertRaises(OSError) as caught:pool.launch("stream-failed",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
  self.assertIs(caught.exception,first);self.assertEqual(len(pool.owner.processes),1)
  self.assert_reaped(pool)
  # The first error remains; missing held stdout is separately inadmissible.
  with self.assertRaises(KeyError):inputs.complete_streams(pool)
  pool.close()
 def test_launch_missing_executable_preserves_first_error_and_created_streams(self):
  pool=self.make_pool()
  with self.assertRaises(FileNotFoundError) as caught:pool.launch("absent-executable",[str(self.root/"not-a-program")])
  self.assertIn("not-a-program",str(caught.exception));self.assertEqual(pool.owner.processes,{})
  self.assert_reaped(pool)
  self.assertEqual((self.stage.path/"absent-executable.stdout").read_bytes(),b"")
 def test_complete_stream_replacement_is_rejected(self):
  pool=self.make_pool()
  pool.launch("fast",[sys.executable,"-I","-B","-c","print('all bytes')"]);pool.wait("fast");self.assert_reaped(pool)
  p=self.stage.path/"fast.stdout";p.unlink();p.write_bytes(b"all bytes\n")
  try:
   with self.assertRaisesRegex(ValueError,"retained child stream was replaced"):inputs.complete_streams(pool)
  finally:pool.close()
 def zip_read(self,raw,expected=None):
  path=self.root/"original.zip";path.write_bytes(raw)
  item={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()} if expected is None else expected
  pool=self.make_pool()
  logical=inputs.declared_extent(path,item,1<<20,pool)
  inventory,readback=transport.extract_payload(path,item,self.root/"payload",pool)
  self.assertEqual(readback["bytes"],logical);self.assert_reaped(pool)
  return inventory,readback
 def test_actual_whole_zip_digest_crc_payload_and_original_modes(self):
  raw=archive_bytes();inventory,readback=self.zip_read(raw)
  self.assertEqual(len(inventory),1)
  self.assertEqual((self.root/"payload/payload/complete.txt").read_bytes(),b"complete original fixture payload\n")
  self.assertEqual(stat.S_IMODE((self.root/"payload").stat().st_mode),0o755)
  self.assertEqual(stat.S_IMODE((self.root/"payload/payload/complete.txt").stat().st_mode),0o644)
 def test_actual_whole_zip_digest_mismatch_refuses_before_output(self):
  raw=archive_bytes()
  with self.assertRaisesRegex(ValueError,"ZIP SHA differs"):self.zip_read(raw,{"bytes":len(raw),"sha256":"0"*64})
  self.assertFalse((self.root/"payload").exists())
 def test_actual_zip_member_crc_corruption_is_not_hidden_by_new_container_digest(self):
  raw=archive_bytes();needle=b"complete original fixture payload\n";self.assertEqual(raw.count(needle),1)
  damaged=raw.replace(needle,b"X"+needle[1:])
  with self.assertRaises(zipfile.BadZipFile):self.zip_read(damaged)
 def test_actual_declared_zip_size_and_combined_decoded_bound_refuse(self):
  raw=archive_bytes();p=self.root/"sized.zip";p.write_bytes(raw);pool=self.make_pool()
  with self.assertRaisesRegex(ValueError,"complete input ZIP"):inputs.declared_extent(p,{"bytes":len(raw)+1},1<<20,pool)
  with self.assertRaisesRegex(ValueError,"combined decoded"):inputs.declared_extent(p,{"bytes":len(raw)},1,pool)
  self.assert_reaped(pool)
 def run_fixture(self,mode,extra=None):
  runtime=self.workspace/"runtime";(runtime/inputs.OWNER_SOURCE).parent.mkdir(parents=True)
  (runtime/inputs.OWNER_SOURCE).write_bytes(OWNER_RAW)
  restore=runtime/inputs.RESTORE_SOURCE
  restore.write_text("import json,os,sys,time\nfrom pathlib import Path\n"
   "mode=os.environ.get('HIA_INPUT_FIXTURE_MODE')\n"
   "if mode=='restore-error':print('first restore fixture failure',file=sys.stderr);sys.exit(19)\n"
   "target=Path(sys.argv[sys.argv.index('--output')+1]);target.mkdir()\n"
   "print(json.dumps({'source_control_fixture_only':True,'argv':sys.argv}))\n")
  planned,rows,run,listing=self.fixture_api()
  bin_path=self.root/"bin";bin_path.mkdir()
  mapping={str(r["api"]["id"]):base64.b64encode(r["raw"]).decode() for r in rows}
  gh=bin_path/"gh"
  gh.write_text("#!"+sys.executable+"\nimport base64,json,os,sys,time\n"
    "mapping="+repr(mapping)+"\n"
    "identifier=sys.argv[-1].split('/')[-2]\n"
    "if os.environ.get('HIA_INPUT_FIXTURE_MODE')=='download-error' and identifier=='1201':\n"
    " print('first download fixture failure',file=sys.stderr);sys.exit(17)\n"
    "raw=base64.b64decode(mapping[identifier]);sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()\n")
  gh.chmod(0o755)
  fake_authority=types.SimpleNamespace(root=runtime,raws={inputs.OWNER_SOURCE:OWNER_RAW},tree="2"*40,verify=lambda:None)
  def api(pool,c,name,endpoint):
   value=run if name=="run-api" else listing
   return value,readers.pin(readers.encoded(value))
  deadline=time.monotonic()+20
  with patch.dict(os.environ,{"PATH":str(bin_path)+":"+os.environ["PATH"],"HIA_INPUT_FIXTURE_MODE":mode}):
   with patch.object(inputs,"owned_authority",return_value=fake_authority),patch.object(inputs,"api",side_effect=api):
    if extra is None:
     result,report=inputs.run(contract,readers,transport,pair,self.stage,deadline,self.workspace,self.temporary,
          SCOPE,ENV,(inputs.OWNER_SOURCE,),{inputs.OWNER_SOURCE:OWNER_RAW})
    else:
     with extra:
      result,report=inputs.run(contract,readers,transport,pair,self.stage,deadline,self.workspace,self.temporary,
          SCOPE,ENV,(inputs.OWNER_SOURCE,),{inputs.OWNER_SOURCE:OWNER_RAW})
  report["source_control_scope"]={"synthetic_git_api_admission":True,"tiny_restore_fixture":True,
    "actual_native_or_complete_original_restore":False}
  save(self.root/"input-result.json",report)
  self.assertEqual(report["absolute_deadline_monotonic"],deadline)
  self.assertTrue(report["cleanup"]["complete"]);self.assertTrue(report["cleanup"]["observed_echild"])
  self.assertEqual(report["cleanup"]["remaining_children"],[]);self.assertEqual(report["cleanup"]["errors"],[])
  for row in report["children"]:
   if row["pid"] is not None:self.assertNotIn(row["pid"],self.module.proc_table())
  return result,report
 def test_actual_tiny_transport_sixteen_payloads_and_restore_join(self):
  result,report=self.run_fixture("success")
  self.assertEqual(result,0);self.assertEqual(report["status"],"COMPLETE_CURRENT_INPUTS")
  self.assertEqual(len(report["artifacts"]),16);self.assertEqual(report["restore"]["returncode"],0)
  self.assertEqual(report["implementation_before"],report["implementation_after"])
  self.assertTrue(all(row["returncode"]==0 for row in report["children"]))
 def test_integrated_download_failure_all_cleanup_and_original_first_error(self):
  result,report=self.run_fixture("download-error")
  self.assertEqual(result,1);self.assertEqual(report["status"],"HOLD")
  self.assertEqual(report["error"]["type"],"ChildFailure");self.assertIn("download-build",report["error"]["message"])
 def test_integrated_restore_failure_all_cleanup_and_original_first_error(self):
  result,report=self.run_fixture("restore-error")
  self.assertEqual(result,1);self.assertEqual(report["status"],"HOLD")
  self.assertEqual(report["error"]["type"],"ChildFailure");self.assertIn("restore-prepared-source",report["error"]["message"])
 def test_integrated_registered_pidfd_failure_keeps_original_error_and_full_streams(self):
  original=os.pidfd_open;first=OSError(errno.EMFILE,"first fixture pidfd")
  used=[]
  def fail_once(*args,**kwargs):
   if not used:used.append(True);raise first
   return original(*args,**kwargs)
  result,report=self.run_fixture("success",patch.object(os,"pidfd_open",side_effect=fail_once))
  self.assertEqual(result,1);self.assertEqual(report["error"]["message"],str(first))
  self.assertEqual(len(report["registered_processes"]),1)
  self.assertIn("download-prepared-source.stdout",report["streams"])
 def test_integrated_stream_open_failure_preserves_first_and_secondary_separately(self):
  original=os.open;first=OSError(errno.EACCES,"first fixture stdout")
  def fail_once(path,flags,*args,**kwargs):
   if path=="download-prepared-source.stdout":raise first
   return original(path,flags,*args,**kwargs)
  result,report=self.run_fixture("success",patch.object(os,"open",side_effect=fail_once))
  self.assertEqual(result,1);self.assertEqual(report["error"]["message"],str(first))
  self.assertTrue(any(r["boundary"]=="complete_raw_input_stream_retention" for r in report["additional_errors"]))
 def test_cleanup_error_never_overwrites_the_original_download_failure(self):
  original=inputs.Pool.cleanup
  def after_actual(pool):
   original(pool);raise RuntimeError("secondary cleanup fixture exception")
  result,report=self.run_fixture("download-error",patch.object(inputs.Pool,"cleanup",after_actual))
  self.assertEqual(result,1);self.assertEqual(report["error"]["type"],"ChildFailure")
  self.assertTrue(any(r["message"]=="secondary cleanup fixture exception" for r in report["additional_errors"]))
 def test_registered_child_absent_from_proc_table_still_uses_original_cleanup(self):
  pool=self.make_pool();original=self.module.proc_table
  def hide_registered():
   table=original()
   for pid in pool.owner.processes:table.pop(pid,None)
   return table
  with patch.object(self.module,"proc_table",side_effect=hide_registered):
   with self.assertRaisesRegex(ValueError,"actual direct child birth") as caught:
    pool.launch("missing-proc",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
  self.assertEqual(len(pool.owner.processes),1)
  pid=next(iter(pool.owner.processes));self.assertIn(pid,original())
  self.assertIn(pid,pool.owner.direct_pidfds);self.assertEqual(pool.rows[0]["pid"],None)
  cleanup=self.assert_reaped(pool)
  save(self.root/"missing-proc.json",{"first_error":str(caught.exception),"registered_pid":pid,
    "cleanup":cleanup,"owner_events":pool.owner.events})
  self.assertTrue((self.stage.path/"missing-proc.stdout").is_file())
  self.assertTrue((self.stage.path/"missing-proc.stderr").is_file());pool.close()
 def test_second_stream_open_failure_retains_first_descriptor_and_caller_fd(self):
  pool=self.make_pool();original_open=os.open;first=OSError(errno.EACCES,"first held stderr failure")
  caller_fd=original_open(self.root,os.O_RDONLY|os.O_DIRECTORY)
  try:
   def fail(path,flags,*args,**kwargs):
    if path=="partial-stream.stderr":raise first
    return original_open(path,flags,*args,**kwargs)
   with patch.object(os,"open",side_effect=fail):
    with self.assertRaises(OSError) as caught:
     pool.launch("partial-stream",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
   self.assertIs(caught.exception,first);held=pool.descriptors[("partial-stream","stdout")][0]
   self.assert_reaped(pool);pool.close()
   with self.assertRaises(OSError) as gone:os.fstat(held)
   self.assertEqual(gone.exception.errno,errno.EBADF);os.fstat(caller_fd)
   save(self.root/"partial-stream.json",{"first_error":str(first),"closed_owned_fd":held,
     "caller_fd_remained_open":True,"cleanup":pool.cleanup_result,"events":pool.owner.events})
  finally:os.close(caller_fd)
 def test_stream_fstat_failure_closes_acquired_fd_and_reaps_real_child(self):
  pool=self.make_pool();original_open=os.open;original_fstat=os.fstat
  first=OSError(errno.EIO,"first held fstat failure");acquired=[]
  def remember(path,flags,*args,**kwargs):
   fd=original_open(path,flags,*args,**kwargs)
   if path=="fstat-failed.stdout":acquired.append(fd)
   return fd
  def fail(fd):
   if acquired and fd==acquired[0]:raise first
   return original_fstat(fd)
  with patch.object(os,"open",side_effect=remember),patch.object(os,"fstat",side_effect=fail):
   with self.assertRaises(OSError) as caught:
    pool.launch("fstat-failed",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
  self.assertIs(caught.exception,first)
  self.assertEqual(pool.descriptors[("fstat-failed","stdout")],(acquired[0],None))
  self.assert_reaped(pool);pool.close()
  with self.assertRaises(OSError) as gone:original_fstat(acquired[0])
  self.assertEqual(gone.exception.errno,errno.EBADF)
  save(self.root/"fstat-failure.json",{"first_error":str(first),"owned_fd_closed":True,
    "cleanup":pool.cleanup_result,"events":pool.owner.events})
 def test_late_fifo_stream_refuses_without_blocking_and_closes_acquired_fd(self):
  pool=self.make_pool();original_open=os.open;acquired=[];swapped=[]
  ordinary=self.stage.path/"fifo-stream.stdout";saved=self.stage.path/"fifo-stream.original-stdout"
  def replace(path,flags,*args,**kwargs):
   if path=="fifo-stream.stdout" and not swapped:
    ordinary.rename(saved);os.mkfifo(ordinary,0o600);swapped.append(True)
   fd=original_open(path,flags,*args,**kwargs)
   if path=="fifo-stream.stdout":acquired.append(fd)
   return fd
  started=time.monotonic()
  try:
   with patch.object(os,"open",side_effect=replace):
    with self.assertRaisesRegex(ValueError,"stream is not ordinary") as caught:
     pool.launch("fifo-stream",[sys.executable,"-I","-B","-c","import time;time.sleep(30)"])
   self.assertLess(time.monotonic()-started,5)
   self.assertEqual(pool.descriptors[("fifo-stream","stdout")],(acquired[0],None))
   self.assert_reaped(pool);pool.close()
   with self.assertRaises(OSError) as gone:os.fstat(acquired[0])
   self.assertEqual(gone.exception.errno,errno.EBADF)
   save(self.root/"fifo-rejection.json",{"first_error":str(caught.exception),"owned_fd_closed":True,
     "cleanup":pool.cleanup_result,"events":pool.owner.events})
  finally:
   if swapped:ordinary.unlink();saved.rename(ordinary)
if __name__=="__main__":
 os.umask(0o022)
 unittest.main(verbosity=2)
