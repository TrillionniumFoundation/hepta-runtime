"""Bounded exact-source trace-cancellation controls; no product/native gate executes."""
import argparse,ast,base64,hashlib,json,os,sys,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path(__file__).absolute().parent))
import trace_source_custody as custody
import trace_phase_owner as owner
START=time.monotonic()
END=START+300
custody.DEADLINE=END

def need(value,label):
    if not value:raise ValueError(label)
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def check():
    if time.monotonic()>END:raise TimeoutError("same trace control300 deadline")
def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def held(path,maximum=64<<20):
    check();return custody.held(Path(path).absolute(),maximum)
def save(path,value):
    raw=value if isinstance(value,bytes) else encoded(value)
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(),0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())
    need(held(path,max(64<<20,len(raw)))[0]==raw,"complete durable output")
    return pin(raw)
def definitions(raw):
    parsed=ast.parse(raw);return {n.name:ast.dump(n,include_attributes=False)
       for n in parsed.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--root",type=Path,required=True);ap.add_argument("--output",type=Path,required=True)
    ap.add_argument("--self-sha256",required=True);ap.add_argument("--manifest-sha256",required=True)
    a=ap.parse_args();root=a.root.absolute();out=a.output.absolute();out.mkdir(mode=0o700)
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"original isolated unoptimized no-bytecode Python")
    need(root!=out and root not in out.parents,"private evidence outside frozen observer")
    report={"schema":"hepta.native-execution-cancellation.source-controls-observation.v1","passed":False,
      "budget_seconds":300,"cleanup_seconds":3,"original_HIA_executed":False,"whole_native_qualified":False,
      "product_refs_modified":False,"original_failures_retained":True}
    inputs={}
    def take(path,wanted=None):
        raw,version=held(path)
        if wanted is not None:need(pin(raw)==wanted,"exact entire input "+str(path))
        if str(path) in inputs:need(inputs[str(path)]==(raw,version),"input changed between held reads")
        inputs[str(path)]=(raw,version);return raw
    try:
        own=take(Path(__file__).absolute())
        need(pin(own)["sha256"]==a.self_sha256,"entire running observer pin")
        manifest_raw=take(root/"observer-pins.json")
        need(pin(manifest_raw)["sha256"]==a.manifest_sha256,"whole source manifest pin")
        manifest=json.loads(manifest_raw)
        for path,wanted in manifest.items():
            need(not path.startswith("/") and ".." not in Path(path).parts,"source relative path")
            take(root/path,wanted)
        for module,wanted in ((custody,{"bytes":12517,"sha256":"c2d66eac2308d68a80bf42d769047e39d581363231a67016bd69288f567d2fd4"}),
          (owner,{"bytes":7157,"sha256":"6cb4eafd34aebf1a9c529d327f075bdb749d4a633a0a9ef69b585216f6d83624"})):
            take(Path(module.__file__).absolute(),wanted)
        old_source=take(root/"inputs/original-trace.py.txt",{"bytes":16024,"sha256":"f44cb510253ba5c7491ece4fcc8efee0649cfa235435de723866177e9f99fd90"})
        old_tests=take(root/"inputs/original-tests.py.txt",{"bytes":14724,"sha256":"884b3d5b3bc08b506697677aef3db488678e0260d84c52cc9ad2d1de69ef4929"})
        current_source=take(root/"tests/hia_native_execution_trace.py")
        current_tests=take(root/"tests/test_hia_native_execution_trace.py")
        audit=take(root/"tests/hia_native_helper_mcp_integration.py",{"bytes":74006,"sha256":"beb5f9f21deff25dd3822c1c73954f99ce9c2c82b3199e824e34de7579924ba5"})
        need(custody.object_sha("blob",old_source)=="2e2f1de79b34ed702da6f20fa3866c8bf308bd44"
             and custody.object_sha("blob",old_tests)=="5a031c3c79e6337197c29519bca8f26eb09bf54e"
             and custody.object_sha("blob",audit)=="8bb5a47923867ee395ce3b8410bb2ed4ad263c6e",
             "actual R5 preimage and audit helper full Git bytes")
        edits=json.loads(take(root/"inputs/whole-inverse.json"))
        need(len(edits)==3,"exact three original-to-candidate edits")
        for path,old,new in (("tests/hia_native_execution_trace.py",old_source,current_source),
                             ("tests/test_hia_native_execution_trace.py",old_tests,current_tests)):
            relevant=[e for e in edits if e["path"]==path];text=old.decode()
            for edit in relevant:
                need(text.count(edit["before"])==1,"one full preimage anchor")
                text=text.replace(edit["before"],edit["after"])
            need(text.encode()==new,"whole candidate forward equality")
            for edit in reversed(relevant):
                need(text.count(edit["after"])==1,"one full inverse anchor")
                text=text.replace(edit["after"],edit["before"])
            need(text.encode()==old,"whole original inverse equality")
        before_defs=definitions(old_source);after_defs=definitions(current_source)
        for name,value in before_defs.items():
            if name!="observe":need(after_defs.get(name)==value,"unchanged original function "+name)
        before_tests=definitions(old_tests);after_tests=definitions(current_tests)
        need(all(after_tests.get(name)==value for name,value in before_tests.items()),"all old test classes unchanged")
        parsed=ast.parse(current_tests);expected=[]
        for node in parsed.body:
            if isinstance(node,ast.ClassDef):
                expected.extend("retained_trace_controls."+node.name+"."+method.name
                  for method in node.body if isinstance(method,ast.FunctionDef) and method.name.startswith("test_"))
        need(len(expected)==19 and len(set(expected))==19,"original10 plus new9 exact actual test methods")
        report.update(candidate_source=pin(current_source),candidate_tests=pin(current_tests),
          original_source=pin(old_source),original_tests=pin(old_tests),whole_forward_inverse=True,
          original_other_functions_equal=True,original_test_classes_equal=True,expected_test_ids=sorted(expected))
        save(out/"source-before.json",{path:{"pin":pin(raw),"version":list(version)} for path,(raw,version) in inputs.items()})
        argv=[sys.executable,"-I","-B",str(root/"scripts/run_trace_controls.py"),str(root),str(out)]
        report["actual_test_owner"]=owner.run(argv,out,"original-ten-plus-cancellation-nine",END)
        actual_raw,actual_version=held(out/"actual-controls.json");actual=json.loads(actual_raw)
        need(actual["passed"] and actual["tests_run"]==19 and not actual["failures"] and not actual["errors"]
             and not actual["skipped"] and sorted(actual["ids"])==sorted(expected),"all19 actual controls without skip")
        inventory={}
        for path in sorted(out.rglob("*")):
            if path.is_dir():continue
            need(not path.is_symlink(),"evidence symlink refused")
            raw,version=held(path)
            inventory[str(path.relative_to(out))]={"pin":pin(raw),"mode":version[2],"version":list(version)}
        save(out/"raw-member-pins.json",inventory)
        for path,value in inputs.items():
            need(held(path)==value,"complete source/input after differs")
        need(held(out/"actual-controls.json")==(actual_raw,actual_version),"actual control receipt changed")
        save(out/"source-after.json",{path:{"pin":pin(raw),"version":list(version)} for path,(raw,version) in inputs.items()})
        report.update(passed=True,status="ACTUAL19_TRACE_CONTROLS_PASS_NOT_NATIVE_QUALIFICATION",
                      actual_controls=actual,actual_report=pin(actual_raw),raw_members=inventory,
                      source_before_after_equal=True,elapsed_seconds=time.monotonic()-START)
        check();rp=save(out/"report.json",report);check()
        raw=held(out/"report.json")[0]
        print("TRACE_CLEANUP_COMPLETE_REPORT_BASE64 "+base64.b64encode(raw).decode("ascii"),flush=True)
        print("TRACE_CLEANUP_CONTROL_TERMINAL "+json.dumps({"passed":True,"report":rp,
             "tests":19,"seconds":time.monotonic()-START}),flush=True)
        check()
    except BaseException as error:
        report.update(passed=False,status="HOLD",error_type=type(error).__name__,error=str(error),
                      traceback=traceback.format_exc(),elapsed_seconds=time.monotonic()-START)
        raw=encoded(report)
        if len(raw)>2<<20:raw=encoded({"passed":False,"status":"HOLD","error":str(error),"oversized_report":pin(raw)})
        with (out/"failure.json").open("xb") as stream:
            os.fchmod(stream.fileno(),0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())
        if (out/"failure.json").read_bytes()!=raw:raise ValueError("HOLD readback changed")
        print("TRACE_CLEANUP_CONTROL_HOLD "+json.dumps({"passed":False,"error":str(error),"failure":pin(raw)}),flush=True)
        raise
if __name__=="__main__":main()
