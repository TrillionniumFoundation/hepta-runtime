"""Run inert observer data controls under the original 20/3 process owner."""
from __future__ import annotations
import hashlib, json, os, stat, sys, time, traceback, types
from pathlib import Path
ROOT=Path("/home/qq/hia-native-word-slot-io-controls-a79e-r2")
OUT=ROOT/"controls-io-r2"
HELPER=ROOT/"reference/run_cost_source_gate.py"
def initial(path,n,sha):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size!=n:raise ValueError("fixed helper type differs")
        raw=b""
        while len(raw)<n:
            chunk=os.read(fd,n-len(raw))
            if not chunk:raise ValueError("fixed helper truncated")
            raw+=chunk
        stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if os.read(fd,1) or stamp(st)!=stamp(os.fstat(fd)) or stamp(st)!=stamp(path.lstat()) or hashlib.sha256(raw).hexdigest()!=sha:
            raise ValueError("fixed helper custody differs")
        return raw
    finally:os.close(fd)
raw=initial(HELPER,29786,"7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360")
h=types.ModuleType("observer_controls_source_helper");h.__file__=str(HELPER);sys.modules[h.__name__]=h
exec(compile(raw,str(HELPER),"exec",dont_inherit=True),h.__dict__)
h.require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable=="/home/qq/hia-mcp-cost-a79e-20261221/.venv/bin/python" and sys.version_info[:2]==(3,14),"original isolated Python required")
h.require(not OUT.exists(),"create-only controls evidence required")
OUT.mkdir(mode=0o700);(OUT/"tmp").mkdir(mode=0o700)
inputs=h.Inputs();primary=None;started=time.monotonic_ns()
report={"schema":"hepta.audit.native-five-word-slot-io-controls.v1","status":"STARTED",
        "native_executed":False,"runtime_executed":False,"project_native_qualification":False,
        "synthetic_receipts_are_not_native_evidence":True,"qualification_seconds":20,"cleanup_seconds":3,
        "commands":[],"evidence_errors":[]}
owner=None

try:
    inputs.read(HELPER,{"bytes":29786,"sha256":"7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360"})
    files=[
        (ROOT/'reference/author_component_slots.py',24696,'60771192f99cebf9a72a649993bc042e2f04bb3de19568ca0e5fa3035ba430c0'),
        (ROOT/'reference/capture_word_contract.py',15057,'a24aa3c2fb4957b7fdb646fdb253ca8504b3c3bbd1ac1a73ad0533a2d4e643eb'),
        (ROOT/'reference/component_slot_model.py',16589,'d564992bc033c7723763cb117684dc0670c279d80d00270f6b5eed6d567f689c'),
        (ROOT/'reference/install_word_read_set.py',42500,'1636b63f4dbb9add3c3998b9a0dbb90d01b2eaf38ccf2d6f8c59cdfc9f4a9838'),
        (ROOT/'reference/run_cost_source_gate.py',29786,'7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360'),
        (ROOT/'reference/run_original_capsule.py',45984,'b48be5113ec5365da9f138b8b1eab10bebee09ed459ae85b89b94e2bfc77e31f'),
        (ROOT/'reference/run_original_component.py',31282,'54926e62b95eac986dcbb1e1a89f687c38e5d3dfb200ae1ca59211d95438d203'),
        (ROOT/'reference/run_original_inventory_install.py',39340,'7dd0f755b87d055a281aef37fae368f54a145f7f43c68bfd36ae0881cb7dc90d'),
        (ROOT/'reference/run_original_word_capsule.py',51750,'0f7d70b0d24ee4b573c01619e3c0573502538dee1b0e64b5cecff5f752cdb893'),
        (ROOT/'reference/run_original_word_install.py',51973,'05b5870740b61f36360d9c2851fcfab4b62efbbee65cc4dfa07503d5635374ab'),
        (ROOT/'reference/run_original_word_launcher.py',43228,'83ca08676fd568d7c71a45373aa9f77013a386dd2eaf65b638c2bcc2f2560bbb'),
        (ROOT/'source/author_word_slots.py',42830,'bcd3f3553c11437672c5f585a2d092722db9a645419581b6ee257a66e70b7655'),
        (ROOT/'source/test_word_slot_io.py',24640,'57d425b43ba40fb6276e228b21cb83d2e1e7f8975900ab7f246a549ff271db0a'),
        (ROOT/'source/word_slot_model.py',18372,'798487e83a38e73d19b05d508773bc87dfef7cb00f048ceafec55d40032a6a99'),
        (Path("/home/qq/hia-core-b0a7-source-export-a79e-r1/Core")/h.OWNER,h.OWNER_PIN["bytes"],h.OWNER_PIN["sha256"])]
    for path,n,d in files:inputs.read(path,{"bytes":n,"sha256":d})
    inputs.read(Path(__file__).absolute())
    author_path=ROOT/'source/author_word_slots.py'
    author=types.ModuleType('actual_final_author_bootstrap');author.__file__=str(author_path);sys.modules[author.__name__]=author
    exec(compile(inputs.read(author_path),str(author_path),'exec',dont_inherit=True),author.__dict__)
    report['actual_reader_bootstrap']={}
    for key,name,wanted in [('source','run_cost_source_gate.py',author.SOURCE_PIN),('native','run_original_component.py',author.NATIVE_PIN),('late','run_original_inventory_install.py',author.LATE_PIN),('capsule','run_original_capsule.py',author.CAPSULE_PIN),('word','run_original_word_launcher.py',author.WORD_LAUNCHER_PIN),('word_install','run_original_word_install.py',author.WORD_INSTALL_PIN),('word_capsule','run_original_word_capsule.py',author.WORD_CAPSULE_PIN),('capture','capture_word_contract.py',author.CAPTURE_PIN)]:
        module=author.fixed_module(ROOT/'reference'/name,wanted,'actual_word_slot_'+key)
        if key!='source':h.require(module.OBSERVER_PIN==author.SOURCE_PIN,'reader helper binding differs')
        report['actual_reader_bootstrap'][key]={'path':module.__file__,**wanted}
    report['word_capsule_reader_frozen']=author.WORD_CAPSULE_PIN is not None
    before={n:{"pin":h.pin(data),"custody":list(c)} for n,(data,c) in inputs.captured.items()}
    h.save(OUT/"SOURCE_BEFORE.json",h.pretty(before))
    owner=types.ModuleType("inert_controls_original_owner")
    owner.__file__=str(Path("/home/qq/hia-core-b0a7-source-export-a79e-r1/Core")/h.OWNER);sys.modules[owner.__name__]=owner
    exec(compile(inputs.read(Path(owner.__file__),h.OWNER_PIN),owner.__file__,"exec",dont_inherit=True),owner.__dict__)
    argv=[sys.executable,"-I","-B",str(ROOT/"source/test_word_slot_io.py"),"-v"]
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TZ":"UTC","PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(OUT/"tmp")}
    invocation={"argv":argv,"cwd":str(ROOT),"env":env,"qualification_seconds":20,"cleanup_seconds":3}
    h.save(OUT/"INVOCATION.json",h.pretty(invocation));report["invocation"]=invocation
    report["owner"]=owner.run_owned(argv,cwd=ROOT,env=env,stdout_path=OUT/"stdout.log",
         stderr_path=OUT/"stderr.log",receipt_path=OUT/"owner.json",qualification_seconds=20,cleanup_seconds=3)
    h.require(h.completed(report["owner"],20),"original 20/3 owner did not complete")
    receipt=inputs.read(OUT/"owner.json");request=inputs.read(OUT/"owner.json.request.json")
    h.require(h.pin(receipt)["sha256"]==report["owner"]["receipt_sha256"]
         and h.pin(request)["sha256"]==report["owner"]["request_sha256"],"original owner raw differs")
    request_value=h.decode(request)
    h.require(request_value["command"]==argv and request_value["env"]==env and request_value["cwd"]==str(ROOT)
        and request_value["qualification_seconds"]==20 and request_value["cleanup_seconds"]==3
        and request_value["deadline_ns"]==request_value["started_ns"]+20000000000,"original owner request/budget differs")
    report.update(h.validate_suite(inputs.read(OUT/"stderr.log"),21))
    report["status"]="PASS"
except BaseException as error:
    primary=error;report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})

finally:
    for stream in ("stdout","stderr"):
        try:
            data,_=h.regular(OUT/(stream+".log"))
            report[stream]={"path":str(OUT/(stream+".log")),**h.pin(data),"text":data.decode("utf-8","strict")}
        except BaseException as error:
            report["status"]="FAIL";report["evidence_errors"].append(stream+": "+repr(error))
            if primary is None:primary=error
            else:primary.add_note(stream+": "+repr(error))
    try:
        inputs.recheck()
        after={n:{"pin":h.pin(data),"custody":list(c)} for n,(data,c) in inputs.captured.items()}
        report["captured_source_unchanged"]=True
        h.save(OUT/"SOURCE_AFTER.json",h.pretty(after))
    except BaseException as error:
        report["status"]="FAIL";report["captured_source_unchanged"]=False
        report["evidence_errors"].append("source-after: "+repr(error))
        if primary is None:primary=error
        else:primary.add_note("source-after: "+repr(error))
    report["elapsed_ns"]=time.monotonic_ns()-started
    try:
        final=h.pretty(report);p=h.save(OUT/"REPORT.json",final)
        print(json.dumps({"status":report["status"],"report":str(OUT/"REPORT.json"),**p},sort_keys=True),flush=True)
    except BaseException as error:
        if primary is None:primary=error
        else:primary.add_note("report: "+repr(error))
if primary is not None:raise primary
