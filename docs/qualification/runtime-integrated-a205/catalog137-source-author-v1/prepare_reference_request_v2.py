#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "reference-execution-v2"
OUTPUT.mkdir(exist_ok=False)
files = {path.name: path.read_bytes() for path in sorted((HERE / "reference").iterdir())}
author = (HERE / "author_policy.py").read_bytes()
driver = '''import hashlib,json,os,signal,stat,subprocess,sys,time,traceback,types
from pathlib import Path
os.umask(0o022)
OUT=Path('/home/qq/hia-current-catalog137-a205-reference-v2');OUT.mkdir(mode=0o700)
FILES=RECIPE_BYTES
AUTHOR=AUTHOR_BYTES
PYTHON='/home/qq/hia-root-a205-cold/python31410-preparation-v1/distribution/bin/python3.14'
report={'schema':'hepta.runtime.current137-original-reference-run.v1','status':'INCOMPLETE','steps':[], 'execution_profile':'operator-current137-v1','original_CI_qualification_transferred':False,'HIA_target_entries':0,'tool_body_calls':0}
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def save():
    path=OUT/'RUN.json.tmp';path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\\n');path.replace(OUT/'RUN.json')
def run(label,argv,budget):
    row={'label':label,'argv':argv,'state':'RUNNING','timeout_seconds':budget};report['steps'].append(row);save()
    start=time.monotonic();child=None
    with (OUT/(label+'.stdout')).open('xb') as stdout,(OUT/(label+'.stderr')).open('xb') as stderr:
        try:
            child=subprocess.Popen(argv,stdout=stdout,stderr=stderr,stdin=subprocess.DEVNULL,start_new_session=True)
            row['pid']=child.pid;save()
            try:row['returncode']=child.wait(timeout=budget);row['state']='COMPLETE'
            except subprocess.TimeoutExpired:row['state']='TIMEOUT';raise
        finally:
            if child is not None and child.poll() is None:
                os.killpg(child.pid,signal.SIGKILL);row['returncode']=child.wait()
            row['wall_seconds']=time.monotonic()-start
            for stream in ('stdout','stderr'):
                path=OUT/(label+'.'+stream);row[stream]={'path':str(path),**pin(path.read_bytes())}
            save()
    if row['returncode']!=0:raise RuntimeError(label+' failed')
    print(json.dumps({'label':label,'returncode':row['returncode'],'wall_seconds':row['wall_seconds']}),flush=True)
try:
    recipe=OUT/'recipe';recipe.mkdir()
    for name,raw in FILES.items():
        assert Path(name).name==name
        (recipe/name).write_bytes(raw)
    report['recipe']={name:pin(raw) for name,raw in FILES.items()}
    source=types.ModuleType('_captured_current137_source_inventory');source.__file__=str(OUT/'source_inventory.py')
    (OUT/'source_inventory.py').write_bytes(AUTHOR)
    exec(compile(AUTHOR,source.__file__,'exec',dont_inherit=True),source.__dict__)
    run('clone-runtime',['git','clone','--no-hardlinks','--depth','1','file:///home/qq/hia-runtime-helper-ordinary-a205-17b-content-v3-r1/runtime',str(OUT/'runtime')],300)
    runtime=OUT/'runtime'
    before=source.source_tree(runtime,source.TARGET)
    original_server=source.physical(runtime/'src/mcp/server.rs')[0]
    (OUT/'COMPLETE_SOURCE_BEFORE.json').write_bytes(source.encode(before))
    report['complete_original_source']={'tuple':source.TARGET,'files':len(before),'bytes':sum(v['bytes'] for v in before.values()),'inventory':pin(source.encode(before))};save()
    path=recipe/'capture_current137.py';raw=FILES[path.name]
    bootstrap='import sys;__file__='+repr(str(path))+';sys.argv[0]=__file__;exec(compile('+repr(raw)+',__file__,"exec",dont_inherit=True),globals())'
    run('original-reference',[PYTHON,'-I','-B','-c',bootstrap,'--target',str(runtime),'--output',str(OUT/'reference'),'--execution-profile','operator-current137-v1'],3600)
    expected_server=original_server+b'\\n'+FILES['observer.rs']
    after={}
    for name,expected in before.items():
        raw,identity=source.physical(runtime/name)
        assert stat.S_IMODE(identity[2])==int(expected['git_mode'][-3:],8)
        if name=='src/mcp/server.rs':assert raw==expected_server
        else:assert pin(raw)=={k:expected[k] for k in ('bytes','sha256')} and tuple(identity)==tuple(expected['physical_identity'])
        after[name]={**pin(raw),'physical_identity':identity}
    assert source.physical(runtime/'examples/hia_catalog_observer.rs')[0]==FILES['main.rs']
    dirty=source.git(runtime,'status','--porcelain=v1','--untracked-files=all').decode().splitlines()
    assert set(dirty)=={' M src/mcp/server.rs','?? examples/hia_catalog_observer.rs'},dirty
    assert source.git(runtime,'rev-parse','HEAD').decode().strip()==source.TARGET['commit']
    assert source.git(runtime,'rev-parse','HEAD^{tree}').decode().strip()==source.TARGET['tree']
    for name,raw in FILES.items():assert source.physical(recipe/name)[0]==raw
    (OUT/'COMPLETE_INSTRUMENTED_SOURCE_AFTER.json').write_bytes(source.encode(after))
    result_raw=(OUT/'reference/result.json').read_bytes();result=json.loads(result_raw)
    assert result['status']=='REFERENCE_EXECUTION_COMPLETE' and result['raw_tools']==137
    assert result['original_list_handler_calls']==216 and result['original_get_info_calls']==9 and result['tool_body_calls']==0
    report.update(status='ACTUAL_CURRENT137_REFERENCE_COMPLETE',reference={'path':str(OUT/'reference/result.json'),**pin(result_raw)},original_source_prefixes_unchanged=True,only_append_observer_and_example=True,whole_runtime_replaced=False,public_transport_executed=False)
except BaseException:
    report.update(status='FAILED',error=traceback.format_exc());save();raise
finally:save()
print(json.dumps({'status':report['status'],'reference':report['reference'],'original_source_files':report['complete_original_source']['files']}),flush=True)
'''.replace("RECIPE_BYTES", repr(files)).replace("AUTHOR_BYTES", repr(author))
(OUTPUT / "DRIVER.py").write_text(driver)
request = {"host": "ai395", "executable": "/usr/bin/python3", "args": ["-I", "-B", "-c", driver],
    "cwd": "/home/qq", "idempotency_key": "hia-a205-current137-original-reference-v2", "timeout_seconds": 4200,
    "cpu_quota_percent": 200, "memory_max_bytes": 8589934592, "nice": 10}
(OUTPUT / "REQUEST.json").write_text(json.dumps(request, sort_keys=True, indent=2) + "\n")
print(json.dumps({"request_bytes": (OUTPUT / "REQUEST.json").stat().st_size,
                  "driver_bytes": len(driver.encode()), "sha256": hashlib.sha256(driver.encode()).hexdigest()}))
