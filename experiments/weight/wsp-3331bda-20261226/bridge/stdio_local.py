import hashlib, sys, json, os, struct, subprocess
from pathlib import Path
from contextlib import contextmanager

def sha(b):
    return hashlib.sha256(b).hexdigest()
@contextmanager
def server(exe,root,config):
    proc=subprocess.Popen([str(exe),'mcp','--path',str(root),'--runtime-config',str(config)],
         env={'PATH':'/usr/bin:/bin','HOME':str(root.parent),'TOKIO_WORKER_THREADS':'1','RAYON_NUM_THREADS':'1'},
         stdin=subprocess.PIPE,stdout=subprocess.PIPE,cwd=root)
    seq=0
    def send(method,params,notify=False):
        nonlocal seq
        seq+=1
        msg=dict(jsonrpc='2.0',method=method,params=params)
        if not notify:
            msg.update(id=seq)
        proc.stdin.write(json.dumps(msg,separators=(',',':')).encode()+b'\n')
        proc.stdin.flush()
        if notify:
            return
        while True:
            obj=json.loads(proc.stdout.readline(4194304))
            if 'id' not in obj:
                continue
            if obj['id']!=seq or 'error' in obj:
                raise ValueError(str(obj.get('error',{}))[:180])
            return obj['result']
    def call(name,**kwargs):
        r=send('tools/call',dict(name=name,arguments=kwargs))
        if r.get('isError'):
            raise ValueError(name+' '+r['content'][0]['text'][:230])
        return json.loads(r['content'][0]['text'])
    try:
        send('initialize',dict(protocolVersion='2026-07-28',capabilities={},clientInfo=dict(name='wsp-local-reproduction',version='1')))
        send('notifications/initialized',{},True)
        assert {'rea_model_session_open','rea_model_session_read','weight_artifact_patch','weight_artifact_restore'} <= {t['name'] for t in send('tools/list',{})['tools']}
        yield call
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=12)==0
