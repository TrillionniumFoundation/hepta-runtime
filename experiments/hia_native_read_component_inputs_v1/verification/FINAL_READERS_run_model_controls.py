"""Run inert observer data controls under the original 20/3 process owner."""
from __future__ import annotations
import hashlib, json, os, stat, sys, time, traceback, types
from pathlib import Path
ROOT=Path("/home/qq/hia-native-three-slot-final-readers-a79e-r1")
OUT=ROOT/"controls-model-r1"
HELPER=ROOT/"reference/run_original_source_gate.py"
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
report={"schema":"hepta.audit.native-three-slot-final-reader-model-controls.v1","status":"STARTED",
        "native_executed":False,"runtime_executed":False,"project_native_qualification":False,
        "synthetic_receipts_are_not_native_evidence":True,"qualification_seconds":20,"cleanup_seconds":3,
        "commands":[],"evidence_errors":[]}
owner=None

try:
    inputs.read(HELPER,{"bytes":29786,"sha256":"7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360"})
    files=[
        (ROOT/'reference/build_current_capsule.py',32043,'152b262d4f4336f08b6d5d19502cbed46fbe42400ba603b3f360ba92ab8f6404'),
        (ROOT/'reference/current_inventory.py',21062,'ed5fbf510f76737efc6feb2ebdee6a6c0542c8e4f3ac47b2f5d1088821e50f03'),
        (ROOT/'reference/hia_native_worker_read_82624_v1__CAPSULE_SOURCE_PINS.json',11624,'77ccc7c1ad229f6a4ebd5c9093c2e17e81fe1f1ae33cf12dd7dfcddc7096bea5'),
        (ROOT/'reference/hia_native_worker_read_82624_v1__CURRENT_INVENTORY_INPUTS.json',14282,'b5329b8616073d0a21af1e8ca44a64d475796632b321e4a7c4704757d83d6b99'),
        (ROOT/'reference/hia_native_worker_read_82624_v1__READ_SET_INPUTS.json',9471,'ad3dd5e32b758ac423f120e22b4ab0c5a68ee079670a141515899cf375705c1e'),
        (ROOT/'reference/hia_native_worker_read_recovery_v1__CAPSULE_SOURCE_PINS.json',11059,'cfd110382a216a82be1505c6978dd7dc1c137081b93ee4c96b603b1cbc5db88d'),
        (ROOT/'reference/install_current_read_set.py',32575,'21ba3f8cc5ab28d9ab53cf47a1c1e6c6d601f7a1271f07333ecce8e6db1ac304'),
        (ROOT/'reference/run_original_component.py',31282,'54926e62b95eac986dcbb1e1a89f687c38e5d3dfb200ae1ca59211d95438d203'),
        (ROOT/'reference/run_original_inventory_install.py',39340,'7dd0f755b87d055a281aef37fae368f54a145f7f43c68bfd36ae0881cb7dc90d'),
        (ROOT/'reference/run_original_source_gate.py',29786,'7e122a25b5b22258ac72fb83018a724e2daca085c2dc5ab8a3ddf9fc1deeb360'),
        (ROOT/'source/author_component_slots.py',24696,'60771192f99cebf9a72a649993bc042e2f04bb3de19568ca0e5fa3035ba430c0'),
        (ROOT/'source/component_slot_model.py',16589,'d564992bc033c7723763cb117684dc0670c279d80d00270f6b5eed6d567f689c'),
        (ROOT/'source/test_component_slot_io.py',11862,'1022a3794404803a069caab4ca0a135de4f192b9647aaf07b9ecc3d3defa1027'),
        (ROOT/'source/test_component_slots.py',15888,'9d14822773e43d6932c07882d9d27199cc0532fc417ba9b0fa0d659e64ca9218'),
        (Path("/home/qq/hia-core-b0a7-source-export-a79e-r1/Core")/h.OWNER,h.OWNER_PIN["bytes"],h.OWNER_PIN["sha256"])]
    for path,n,d in files:inputs.read(path,{"bytes":n,"sha256":d})
    inputs.read(Path(__file__).absolute())
    author_path=ROOT/'source/author_component_slots.py'
    author=types.ModuleType('actual_final_author_bootstrap');author.__file__=str(author_path);sys.modules[author.__name__]=author
    exec(compile(inputs.read(author_path),str(author_path),'exec',dont_inherit=True),author.__dict__)
    report['actual_reader_bootstrap']={}
    for key,name,wanted in [('source','run_original_source_gate.py',author.SOURCE_PIN),('native','run_original_component.py',author.NATIVE_PIN),('late','run_original_inventory_install.py',author.LATE_PIN)]:
        module=author.fixed_module(ROOT/'reference'/name,wanted,'current_three_slot_'+key)
        if key!='source':h.require(module.OBSERVER_PIN==author.SOURCE_PIN,'reader helper binding differs')
        report['actual_reader_bootstrap'][key]={'path':module.__file__,**wanted}
    before={n:{"pin":h.pin(data),"custody":list(c)} for n,(data,c) in inputs.captured.items()}
    h.save(OUT/"SOURCE_BEFORE.json",h.pretty(before))
    owner=types.ModuleType("inert_controls_original_owner")
    owner.__file__=str(Path("/home/qq/hia-core-b0a7-source-export-a79e-r1/Core")/h.OWNER);sys.modules[owner.__name__]=owner
    exec(compile(inputs.read(Path(owner.__file__),h.OWNER_PIN),owner.__file__,"exec",dont_inherit=True),owner.__dict__)
    argv=[sys.executable,"-I","-B",str(ROOT/"source/test_component_slots.py"),"-v"]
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
    report.update(h.validate_suite(inputs.read(OUT/"stderr.log"),12))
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
