#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual MCP SDK and independent bounded stdio transcript tests."""
import argparse, asyncio, base64, copy, datetime, hashlib, importlib.metadata, json, os, select, subprocess, sys, time
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
import jsonschema

D=Path(__file__).resolve().parent
PROFILE='hepta.hia.experimental.agent.constant-divide-rust-mcp-stdio.v1'
VERSION='2025-11-25'
TARGET='x86_64-linux-gnu'
TOOLS=('hia_constant_plan_describe','hia_constant_plan_emit','hia_constant_plan_verify')
sha=lambda b:hashlib.sha256(b).hexdigest()
canonical=lambda x:json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')
NODE='let s="";process.stdin.on("data",d=>s+=d);process.stdin.on("end",()=>process.stdout.write(JSON.stringify(JSON.parse(s))))'
def relay(value):return subprocess.check_output(['node','-e',NODE],input=canonical(value),timeout=10)

def assert_positive(row,emit,verify):
    er=emit['result'];vr=verify['result']
    obj=base64.b64decode(er['object_base64'],validate=True)
    proof=base64.b64decode(er['proof_json_base64'],validate=True)
    plan=base64.b64decode(er['exact_machine_plan_json_base64'],validate=True)
    assert er['artifact_sha256']==row['artifact_sha256']==sha(obj)==vr['artifact_sha256']
    assert er['proof_sha256']==sha(proof)==vr['proof_sha256'] and er['proof_json_base64']==vr['proof_json_base64']
    assert er['machine_plan_sha256']==sha(plan)==row['exact_plan_sha256']
    assert json.loads(plan)['divisor']==int(row['wire']['divisor'])
    assert json.loads(plan).get('magic')==(int(row['wire']['magic']) if 'magic' in row['wire'] else None)
    assert er['divisor_decimal']==row['wire']['divisor'] and er['decoded_magic_decimal']==row['wire'].get('magic')
    assert [x['result'] for x in er['obligations']]==['sat','unsat','unsat'] and vr['obligations']==er['obligations']
    assert er['publication_performed'] and not vr['publication_performed'] and vr['object_base64'] is None
    assert all(v is False for v in emit['authority'].values()) and emit['authority']==verify['authority']
    return {'wire':row['wire'],'artifact_sha256':sha(obj),'artifact_bytes':len(obj),'proof_sha256':sha(proof),'exact_plan_sha256':sha(plan)}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source-root','solver-root','scratch-root','output','transcript'):p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args();assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
    worker=D/'worker.py';catalog_file=D/'catalog.json';manifest=json.loads((D/'manifest.json').read_bytes())
    catalog=json.loads(catalog_file.read_bytes());rows=json.loads((D/'fixtures.json').read_bytes())['rows']
    sidecar=D/'sidecar';pins=[sha(sidecar.read_bytes()),sha(worker.read_bytes()),sha(catalog_file.read_bytes()),manifest['backend_sha256']]
    args=['--profile',PROFILE,'--python',str(Path(sys.executable).resolve()),'--worker',str(worker),'--catalog',str(catalog_file),
          '--source-root',str(a.source_root),'--solver-root',str(a.solver_root),'--scratch-root',str(a.scratch_root)]
    for name,pin in zip(('sidecar','worker','catalog','backend'),pins):args+=['--expected-'+name+'-sha256',pin]
    schemas={t['name']:jsonschema.Draft202012Validator(t['outputSchema']) for t in catalog['tools']}
    def eargs(row):return {'catalog_sha256':pins[2],'target':TARGET,'core_asm':row['core_asm'],'machine_plan':row['wire']}
    def vargs(row,result):return {'catalog_sha256':pins[2],'target':TARGET,'core_asm':row['core_asm'],'plan_schema':row['wire']['schema'],'object_base64':result['result']['object_base64']}
    def valid(envelope,name,ok=True):
        schemas[name].validate(envelope);assert envelope['status']==('completed' if ok else 'rejected')
        assert [envelope[x] for x in ('worker_sha256','catalog_sha256','backend_sha256')]==pins[1:]
        assert envelope['tool']==name and envelope['authority']==manifest['authority']
        return envelope
    async def sdk():
        async with stdio_client(StdioServerParameters(command=str(sidecar),args=args),errlog=sys.stderr) as (r,w):
            async with ClientSession(r,w,read_timeout_seconds=datetime.timedelta(seconds=60)) as s:
                init=await s.initialize()
                assert init.protocolVersion==VERSION and init.serverInfo.name==PROFILE and init.capabilities.tools.listChanged is False
                listed=await s.list_tools()
                listed_json=[t.model_dump(mode='json',by_alias=True,exclude_none=True) for t in listed.tools]
                assert listed_json==catalog['tools'] and listed.nextCursor is None
                assert (await s.send_ping()) is not None
                async def invoke(name,args,ok=True):
                    result=await s.call_tool(name,args)
                    assert result.isError is not ok
                    return valid(result.structuredContent,name,ok)
                desc=await invoke(TOOLS[0],{});assert desc['result']==manifest
                positives=[]
                for row in rows:
                    emit=await invoke(TOOLS[1],eargs(row))
                    verify=await invoke(TOOLS[2],vargs(row,emit))
                    positives.append(assert_positive(row,emit,verify))
                bad=copy.deepcopy(eargs(rows[0]));bad['machine_plan']['divisor']=int(bad['machine_plan']['divisor'])
                escaped=await invoke(TOOLS[1],bad,False);assert escaped['result'] is None
                return {'client_version':importlib.metadata.version('mcp'),'initialize':init.model_dump(mode='json',by_alias=True,exclude_none=True),
                        'exact_catalog_sha256':sha(canonical(listed_json)),'positives':positives,'rejected_numeric_wire':escaped['error']}
    sdk_result=asyncio.run(sdk())
    print('actual Rust rmcp server + MCP Python client: initialize/list/ping/describe + 15 emit/verify + numeric refusal PASS',flush=True)
    transcript=[];raw_positives=[];controls=[]
    class Raw:
        def __init__(self):
            self.p=subprocess.Popen([str(sidecar),*args],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            self.next=0
        def send(self,raw,expect=True):
            self.p.stdin.write(raw+b'\n');self.p.stdin.flush()
            if not expect:
                assert not select.select([self.p.stdout],[],[],0.15)[0];return
            assert select.select([self.p.stdout],[],[],50)[0],'response timeout'
            out=self.p.stdout.readline();assert len(out)<=65536 and out.endswith(b'\n'),out[:80]
            val=json.loads(out)
            transcript.append({'request_base64':base64.b64encode(raw).decode(),'response_base64':base64.b64encode(out[:-1]).decode()})
            return val
        def call(self,method,params={},node=False,ident=None):
            self.next+=1
            message={'jsonrpc':'2.0','id':self.next if ident is None else ident,'method':method,'params':params}
            result=self.send(relay(message) if node else canonical(message));assert result['id']==message['id']
            return result
        def init(self):
            init=self.call('initialize',{'protocolVersion':VERSION,'clientInfo':{'name':'test','version':'1'},'capabilities':{}})
            assert init['result']['serverInfo']['name']==PROFILE
            self.send(canonical({'jsonrpc':'2.0','method':'notifications/initialized'}),False)
            return init
        def finish(self,expected=0):
            self.p.stdin.close();assert self.p.wait(timeout=40)==expected
            assert self.p.stderr.read()==(b'Selected Rust auxiliary MCP startup or transport refused\n' if expected else b'');assert self.p.stdout.read()==b''
    c=Raw()
    def refusal(label,r,code):
        assert r['error']['code']==code and 'result' not in r,(label,r);controls.append({'label':label,'code':code})
    refusal('before init',c.call('tools/list'),-32600)
    refusal('unsupported version',c.call('initialize',{'protocolVersion':'2024-11-05','clientInfo':{'name':'test','version':'1'},'capabilities':{}}),-32602)
    assert c.call('initialize',{'protocolVersion':VERSION,'clientInfo':{'name':'test','version':'1'},'capabilities':{}})['result']['protocolVersion']==VERSION
    refusal('before initialized notification',c.call('tools/list'),-32600)
    c.send(canonical({'jsonrpc':'2.0','method':'notifications/initialized'}),False)
    assert c.call('tools/list',node=True)['result']['tools']==catalog['tools']
    for i,row in enumerate(rows):
        def invoke(name,args,ok=True):
            r=c.call('tools/call',{'name':name,'arguments':args},node=True)
            assert r['result']['isError'] is not ok
            return valid(r['result']['structuredContent'],name,ok)
        e=invoke(TOOLS[1],eargs(row));v=invoke(TOOLS[2],vargs(row,e));raw_positives.append(assert_positive(row,e,v))
        if i==0: first_object=e['result']['object_base64']
    assert raw_positives==sdk_result['positives']
    desc=c.call('tools/call',{'name':TOOLS[0],'arguments':{}},node=True);assert desc['result']['structuredContent']['result']==manifest
    for method in ('resources/list','prompts/list','hia_adopt','completion/complete','sampling/createMessage','tools/execute'):
        refusal('unavailable '+method,c.call(method),-32601)
    for name in ('hia_adopt','hia_emit','hia_evaluate','hia_slot_status','hia_rollback','hia_execute','unknown'):
        refusal('unregistered '+name,c.call('tools/call',{'name':name,'arguments':{}}),-32602)
    refusal('pagination cursor',c.call('tools/list',{'cursor':'next'}),-32602)
    refusal('unselected tool meta',c.call('tools/call',{'name':TOOLS[0],'arguments':{},'_meta':{'extra':True}}),-32602)
    refusal('unselected execution argument via call',c.call('tools/call',{'name':TOOLS[1],'arguments':eargs(rows[0]),'execution':True}),-32602)
    first=c.call('ping',ident='once');assert first['result']=={}
    refusal('duplicate id',c.call('ping',ident='once'),-32600)
    refusal('reinitialize',c.call('initialize',{}),-32602)
    refusal('duplicate JSON member',c.send(b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}'),-32700)
    refusal('batch',c.send(b'[{"jsonrpc":"2.0","method":"ping","id":1}]'),-32600)
    refusal('fraction',c.send(b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1.2}}'),-32700)
    for label,argmut in (
       ('u64 numeric',lambda x:x['machine_plan'].__setitem__('magic',1)),
       ('noncanonical decimal',lambda x:x['machine_plan'].__setitem__('divisor','02')),
       ('wrong catalog',lambda x:x.__setitem__('catalog_sha256','0'*64)),
       ('wrong target',lambda x:x.__setitem__('target','aarch64-linux-android')),
       ('wrong Core digest',lambda x:x['machine_plan'].__setitem__('core_sha256','0'*64)),
       ('explicit execution',lambda x:x.__setitem__('execute',True)),
       ('u64 overflow',lambda x:x['machine_plan'].__setitem__('divisor','18446744073709551616'))):
        bad=copy.deepcopy(eargs(rows[0]));argmut(bad);r=c.call('tools/call',{'name':TOOLS[1],'arguments':bad},node=True)['result']
        assert r['isError'] is True and valid(r['structuredContent'],TOOLS[1],False)['result'] is None
        controls.append({'label':label,'worker_code':r['structuredContent']['error']['code']})
    # Valid shape but wrong source proves actual independent checker rejection.
    bad_verify=vargs(rows[1],{'result':{'object_base64':base64.b64encode(b'not an object').decode()}})
    r=c.call('tools/call',{'name':TOOLS[2],'arguments':bad_verify})['result']
    assert r['isError'] and valid(r['structuredContent'],TOOLS[2],False)['result'] is None
    controls.append({'label':'invalid supplied object','worker_code':r['structuredContent']['error']['code']})
    # Actual valid-shaped supplied object against a different admitted Core.
    wrong=vargs(rows[1],{'result':{'object_base64':first_object}})
    r=c.call('tools/call',{'name':TOOLS[2],'arguments':wrong},node=True)['result']
    proof=valid(r['structuredContent'],TOOLS[2],False)['result']
    assert r['isError'] and proof['ok'] is False and proof['obligations'][-1]['counterexample']=='2'
    assert proof['object_base64'] is None and not proof['publication_performed']
    controls.append({'label':'independent wrong Core counterexample','counterexample':'2','proof_sha256':proof['proof_sha256']})
    # Real 1 MiB exact newline-inclusive input and 256-request ceiling.
    c.next+=1;msg={'jsonrpc':'2.0','id':c.next,'method':'ping'}
    raw=canonical(msg);r=c.send(raw+b' '*(1048576-len(raw)-1));assert r['result']=={}
    # Dedicated new separate session avoids counting malformed ID attempts from the main session.
    c.finish()
    bound=Raw();bound.init()
    for ident in range(2,257):assert bound.call('ping',ident=ident)['result']=={}
    refusal('257th unique id',bound.call('ping',ident=257),-32600);bound.finish()
    # Oversize frame terminates rather than reading rest as a future request.
    overflow=Raw();refusal('oversize frame',overflow.send(b'x'*(1048576+1)),-32700);overflow.finish(2)
    for key in ('sidecar','worker','catalog','backend'):
        bad=list(args);i=bad.index('--expected-'+key+'-sha256')+1;bad[i]='0'*64
        r=subprocess.run([str(sidecar),*bad],input=b'',capture_output=True,timeout=45)
        assert r.returncode==2 and not r.stdout and r.stderr==b'Selected Rust auxiliary MCP startup or transport refused\n'
        controls.append({'label':'bad startup '+key,'exit':r.returncode})
    assert not list(a.scratch_root.iterdir())
    # Only well-formed positive messages are sent through official typed Rust
    # codec in separate observer. Retain malformed transcript raw as negatives.
    out=canonical({'schema':'hepta.hia.experimental.constant-rust-mcp-stdio-qualification.v1','pins':pins,
      'sdk':sdk_result,'node_relay_positives':raw_positives,'controls':controls,'transcript_rows':len(transcript),
      'max_observed_response_bytes':max(len(base64.b64decode(x['response_base64']))+1 for x in transcript),'scratch_empty':True,
      'ordinary_mcp_catalog_unchanged':True,'installed_or_production':False})
    a.output.write_bytes(out);a.transcript.write_bytes(canonical(transcript))
    print('actual raw MCP Node relay 15 emit/verify + controls:',len(controls),'transcript:',len(transcript),'response max:',json.loads(out)['max_observed_response_bytes'],flush=True)

if __name__=='__main__':main()
