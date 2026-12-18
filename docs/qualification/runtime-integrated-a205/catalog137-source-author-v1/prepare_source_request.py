#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the exact bounded source-author request before remote dispatch."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = "/home/qq/hia-current-catalog137-a205-source-v1"
PYTHON = "/home/qq/hia-root-a205-cold/python31410-preparation-v1/distribution/bin/python3.14"
author = (HERE / "author_policy.py").read_bytes()
driver = '''import hashlib,json,os,subprocess,sys,time,traceback
from pathlib import Path
os.umask(0o022)
OUT=Path(REMOTE_OUT)
OUT.mkdir(mode=0o700)
AUTHOR=CAPTURED_AUTHOR
(OUT/"author_policy.py").write_bytes(AUTHOR)
report={"schema":"hepta.runtime.catalog137-source-author-run.v1","status":"INCOMPLETE","native_calls":0,"steps":[],"author":{"bytes":len(AUTHOR),"sha256":hashlib.sha256(AUTHOR).hexdigest()},"environment":{"uname":list(os.uname()),"driver_python":sys.version}}
def save():
    temp=OUT/"RUN.json.tmp"
    temp.write_text(json.dumps(report,sort_keys=True,indent=2)+"\\n")
    temp.replace(OUT/"RUN.json")
def run(label,argv,budget):
    row={"label":label,"argv":argv,"timeout_seconds":budget,"state":"RUNNING"}
    report["steps"].append(row);save();begin=time.monotonic()
    with (OUT/(label+".stdout")).open("xb") as stdout,(OUT/(label+".stderr")).open("xb") as stderr:
        try:
            child=subprocess.run(argv,stdout=stdout,stderr=stderr,timeout=budget,check=False)
            row.update(returncode=child.returncode,state="COMPLETE")
        except subprocess.TimeoutExpired:
            row.update(state="TIMEOUT",returncode=None)
            raise
        finally:
            row["wall_seconds"]=time.monotonic()-begin
            for stream in ("stdout","stderr"):
                path=OUT/(label+"."+stream);raw=path.read_bytes()
                row[stream]={"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
            save()
    if child.returncode:raise RuntimeError(label+" failed")
    print(json.dumps({"label":label,"returncode":child.returncode,"wall_seconds":row["wall_seconds"]}),flush=True)
try:
    run("clone-runtime",["git","clone","--no-hardlinks","--depth","1","file:///home/qq/hia-runtime-helper-ordinary-a205-17b-content-v3-r1/runtime",str(OUT/"runtime")],300)
    run("clone-hepta",["git","clone","--no-hardlinks","--depth","1","file:///home/qq/hia-root-a205-cold/Hepta-main-03b2",str(OUT/"hepta")],300)
    bootstrap="import sys;__file__="+repr(str(OUT/"author_policy.py"))+";sys.argv[0]=__file__;exec(compile("+repr(AUTHOR)+",__file__,'exec',dont_inherit=True),globals())"
    run("author-current137",[QUALIFICATION_PYTHON,"-I","-B","-c",bootstrap,"--runtime",str(OUT/"runtime"),"--hepta",str(OUT/"hepta"),"--output",str(OUT/"source-author")],60)
    raw=(OUT/"source-author/REPORT.json").read_bytes();value=json.loads(raw)
    assert value["status"]=="SOURCE_AUTHOR_PASS" and value["tool_names"]==137 and value["hia_tool_names"]==12 and value["native_calls"]==0
    report.update(status="SOURCE_AUTHOR_PASS",report={"path":str(OUT/"source-author/REPORT.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},generated=value["generated"],current_tool_metadata_observed=False)
except BaseException:
    report.update(status="FAILED",error=traceback.format_exc());save();raise
finally:save()
print(json.dumps({"status":report["status"],"source_sha256":report["generated"]["source_sha256"],"source_bytes":report["generated"]["source_bytes"],"functions":report["generated"]["functions"],"operations":report["generated"]["operations"],"native_calls":0}),flush=True)
'''.replace("REMOTE_OUT", repr(OUT)).replace("CAPTURED_AUTHOR", repr(author)).replace("QUALIFICATION_PYTHON", repr(PYTHON))
(HERE / "DRIVER.py").write_text(driver)
request = {"host": "ai395", "executable": "/usr/bin/python3", "args": ["-I", "-B", "-c", driver],
           "cwd": "/home/qq", "idempotency_key": "hia-a205-catalog137-source-author-v1",
           "timeout_seconds": 720, "cpu_quota_percent": 200, "memory_max_bytes": 8589934592, "nice": 10}
(HERE / "REQUEST.json").write_text(json.dumps(request, sort_keys=True, indent=2) + "\n")
print(json.dumps({"request_bytes": (HERE / "REQUEST.json").stat().st_size, "author_bytes": len(author),
                  "author_sha256": hashlib.sha256(author).hexdigest(), "remote_output": OUT}, sort_keys=True))
