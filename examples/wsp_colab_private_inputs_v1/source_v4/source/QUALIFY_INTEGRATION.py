# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One source-pinned local mock integration qualification; no cloud/native work."""
import ast, hashlib, io, json, os, pathlib, resource, signal, sys, time, unittest
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parent
def sha(raw):return hashlib.sha256(raw).hexdigest()
def put(path,raw):
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
def main():
    started=time.monotonic()
    raw=(HERE/"INTEGRATION_QUALIFICATION_PROTOCOL_V4.json").read_bytes()
    if len(sys.argv)!=2 or sha(raw)!=sys.argv[1]:raise ValueError("protocol_identity")
    p=json.loads(raw)
    for name,rec in p["sources"].items():
        b=(ROOT/name).read_bytes()
        if len(b)!=rec["bytes"] or sha(b)!=rec["sha256"]:raise ValueError("source_identity:"+name)
    out=ROOT/"integration_qualification_v4";out.mkdir(mode=0o700,exist_ok=False)
    put(out/"ATTEMPT.json",json.dumps({"protocol_sha256":sha(raw),
        "expected_tests":4,"sources":p["sources"]},sort_keys=True).encode()+b"\n")
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_FSIZE,(2<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));signal.alarm(15)
    parsed=[]
    for name in p["sources"]:
        if name in p["changed_python_sources"]:
            ast.parse((ROOT/name).read_bytes(),filename=name);parsed.append(name)
    sys.path.insert(0,str(ROOT/"generated"));sys.path.insert(0,str(HERE))
    import test_wrapper_chain
    log=io.StringIO()
    result=unittest.TextTestRunner(stream=log,verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromNames(p['selected_tests'],test_wrapper_chain))
    signal.alarm(0);b=log.getvalue().encode();put(out/"unittest.txt",b)
    receipt={"schema":"colab-private-input-integration-qualification-v4",
        "status":"PASS" if result.wasSuccessful() and result.testsRun==4 and not result.skipped else "FAIL",
        "tests_run":result.testsRun,"failures":len(result.failures),
        "errors":len(result.errors),"skips":len(result.skipped),
        "ast_parsed":parsed,"wall_seconds":time.monotonic()-started,
        "python":sys.version,"executable":sys.executable,
        "affinity":sorted(os.sched_getaffinity(0)),
        "unittest_log":{"bytes":len(b),"sha256":sha(b)},
        "actual_operations":{"provider":0,"H":0,"new_runtime":0,"Popen":0,
            "native":0,"model":0,"solver":0,"DP":0},
        "scope":"actual patched Router/SQLite/flock and Engine ledger; SDK and Popen injected fakes",
        "original_24_stage_tests_repeated":False,"deployed":False}
    put(out/"RESULT.json",json.dumps(receipt,sort_keys=True,indent=2).encode()+b"\n")
    print(json.dumps(receipt,sort_keys=True))
    return 0 if receipt["status"]=="PASS" else 1
if __name__=="__main__":raise SystemExit(main())
