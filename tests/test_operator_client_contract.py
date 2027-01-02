#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual shipped HTTP Client contract tests; no installer, SSH, or service action runs."""
import ast
import copy
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('operator_contract_client',ROOT/'tests/runtime_http_acceptance.py')
client_module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(client_module)
Client=client_module.Client
TOKEN='local-operator-contract-test-only'


class Entry:
    """Compile actual pure helpers, report expressions, and outbound calls."""
    def __init__(self,name):
        self.name=name
        self.path=ROOT/'deploy'/name
        self.tree=ast.parse(self.path.read_text())
        self.main=next(n for n in self.tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
        self.scope={'os':os,'pathlib':pathlib,'json':json,'secrets':secrets,'re':re,
                    'time':time,'hashlib':hashlib,'subprocess':subprocess}
        selected=[n for n in self.tree.body if
                  (isinstance(n,ast.FunctionDef) and n.name!='main') or
                  (isinstance(n,ast.Assign) and isinstance(n.value,ast.Constant)
                   and all(isinstance(target,ast.Name) for target in n.targets))]
        exec(compile(ast.Module(body=selected,type_ignores=[]),str(self.path),'exec'),self.scope)
        assigned={n.targets[0].id:n for n in ast.walk(self.main) if isinstance(n,ast.Assign)
                  and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)}
        self.report_node=assigned['report']
        self.attempt_node=assigned['probe_attempt']
        self.uid_call=self.call('process_start','/usr/bin/id')
        writer='atomic_write' if name.startswith('install-') else 'atomic'
        writes=[n for n in ast.walk(self.main) if isinstance(n,ast.Call) and
                isinstance(n.func,ast.Name) and n.func.id==writer and n.args and
                any(isinstance(x,ast.Attribute) and x.attr=='out' for x in ast.walk(n.args[0]))]
        self.report_write=min(writes,key=lambda n:n.lineno)

    def call(self,name,executable=None):
        found=[]
        for node in ast.walk(self.main):
            if not isinstance(node,ast.Call) or not isinstance(node.func,ast.Attribute):continue
            if node.func.attr!='call' or not node.args or not isinstance(node.args[0],ast.Constant):continue
            if node.args[0].value!=name:continue
            if executable is not None and not any(isinstance(x,ast.Constant) and x.value==executable for x in ast.walk(node.args[1])):continue
            found.append(node)
        if len(found)!=1:raise AssertionError((name,executable,len(found)))
        return found[0]

    def report(self,hosts,config,output):
        values={'meta':copy.deepcopy(hosts),'hosts':copy.deepcopy(hosts),
                'matrix':{'source_revision':'a'*40},'digest':'b'*64,'old_sha':'c'*64,
                # Report-expression inputs only; this fixture does not admit or execute a matrix.
                'matrix_path':output.with_suffix('.matrix.json'),
                'matrix_pin':{'bytes':29,'sha256':'d'*64},
                'binding':{'fixture':'already-admitted-matrix-context'},
                'stamp':'test-attempt','backup':output.with_suffix('.service'),
                'recovery_before':{'selection':{'profile':'desktop-commander-user-v1'},
                                   'service':{'pid':123}},
                'checks':[],'a':SimpleNamespace(out=str(output),remote_state_namespace=None)}
        if 'configured_probe_targets' in self.scope:
            values['targets']=self.scope['configured_probe_targets'](hosts,config)
        values={**self.scope,**values}
        exec(compile(ast.Module(body=[self.attempt_node,self.report_node],type_ignores=[]),
                     str(self.path),'exec'),values)
        return values

    def persist(self,values):
        eval(compile(ast.Expression(self.report_write),str(self.path),'eval'),self.scope,values)

    def request(self,node,values,client,host):
        return eval(compile(ast.Expression(node),str(self.path),'eval'),
                    self.scope,{**values,'client':client,'name':host})


class Refusal(Exception):
    pass


class ContractHTTP:
    def __init__(self,hosts):
        self.hosts=hosts
        self.calls=[]
        self.bindings={}
        self.jobs={}
        self.effects=0
        self.rows=[]
        self.observations={}
        self.pages=None
        self.page_number=0
        self.tool_error=None
        fixture=self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_args):pass
            def do_POST(self):
                if self.headers.get('X-Hepta-Runtime-Token')!=TOKEN:
                    self.send_error(401);return
                packet=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                method=packet['method']
                if method=='notifications/initialized':
                    self.send_response(202);self.send_header('Content-Length','0');self.end_headers();return
                if method=='initialize':
                    result={'protocolVersion':'2025-06-18','capabilities':{'tools':{}},
                            'serverInfo':{'name':'operator-contract-fixture','version':'1'}}
                elif method=='tools/call':
                    request=packet['params']
                    try:
                        answer=fixture.call(request['name'],request['arguments'])
                        result={'isError':False,'content':[{'type':'text','text':json.dumps(answer)}]}
                    except Refusal as error:
                        result={'isError':True,'content':[{'type':'text','text':str(error)}]}
                else:raise AssertionError(method)
                raw=json.dumps({'jsonrpc':'2.0','id':packet['id'],'result':result}).encode()
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Mcp-Session-Id','contract-fixture-session')
                self.send_header('Content-Length',str(len(raw)))
                self.end_headers();self.wfile.write(raw)
        self.server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.thread=threading.Thread(target=lambda:self.server.serve_forever(poll_interval=.01),daemon=True)
        self.thread.start()
        self.url='http://127.0.0.1:%d/mcp'%self.server.server_address[1]

    def client(self):return Client(self.url,TOKEN)
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2)

    def admit(self,tool,arguments):
        key=arguments.get('idempotency_key')
        if not isinstance(key,str) or not key.strip() or len(key.encode())>256:
            raise Refusal('idempotency_key is mandatory and must contain 1..256 nonblank bytes')
        host=arguments.get('host')
        if host not in self.hosts:raise Refusal('unknown configured host')
        identity=(host,key);old=self.bindings.get(identity)
        if old:
            if old['tool']!=tool or old['arguments']!=arguments:
                raise Refusal('idempotency key is already bound to a different request')
            return old['job_id'],True
        self.effects+=1;job='job-%04d'%self.effects
        self.bindings[identity]={'tool':tool,'arguments':copy.deepcopy(arguments),'job_id':job}
        if tool=='process_start' and arguments['executable']=='/usr/bin/id':
            stdout=str(self.hosts[host]['uid'])+'\n'
        elif tool=='process_start' and arguments['executable']=='/usr/bin/sudo':
            # Model wire admission only; this fixture never executes sudo.
            if arguments['args']!=['-n','--','/usr/bin/id','-u']:
                raise Refusal('unexpected optional sudo probe arguments')
            stdout='0\n'
        elif tool=='process_start':
            if arguments['executable']!='/usr/bin/python3' or arguments['cwd']!=self.hosts[host]['home']:
                raise Refusal('directory probe did not select the target home')
            stdout=json.dumps({'path':arguments['args'][-1],'uid':self.hosts[host]['uid']})+'\n'
        else:stdout='COUNT=1\n'
        self.jobs[job]={'host':host,'stdout':stdout,'complete':True,'state':'succeeded'}
        return job,False

    def call(self,tool,arguments):
        self.calls.append((tool,copy.deepcopy(arguments)))
        if self.tool_error==tool:raise Refusal('target observation unavailable')
        if tool in ('process_start','shell_start','pty_start'):
            job,reused=self.admit(tool,arguments)
            return {'session_id':'dpty-'+job,'reused':reused} if tool=='pty_start' else {'job':{'id':job},'reused':reused}
        if tool in ('process_wait','process_read'):
            job=self.jobs[arguments['job_id']]
            if job['host']!=arguments['host']:raise Refusal('job host binding differs')
            return {'state':job['state'],'output_complete':job['complete']} if tool=='process_wait' else {'stdout':{'text':job['stdout']},'stderr':{'text':''}}
        if tool=='pty_list':
            if self.pages is not None:
                page=self.pages[self.page_number];self.page_number+=1;return copy.deepcopy(page)
            limit=arguments.get('limit',128)
            if type(limit) is not int or not 1<=limit<=128:raise Refusal('invalid PTY page bound')
            after=arguments.get('after_session_id')
            rows=[row for row in self.rows if after is None or row['session_id']>after]
            selected=rows[:limit];more=len(rows)>limit
            return {'sessions':selected,'has_more':more,
                    'next_after_session_id':selected[-1]['session_id'] if more else None,
                    'snapshot_semantics':'live_lexicographic_cursor'}
        if tool=='pty_read':
            host,identity=arguments['host'],arguments['session_id']
            return copy.deepcopy(self.observations.get(identity,{'host':host,'session_id':identity,
                'status':{'state':'exited','exit_code':0},'output_complete':True}))
        raise Refusal('unexpected contract operation: '+tool)


def pty_row(index,host='ai395'):
    return {'host':host,'session_id':'dpty-contract-%06d'%index,
            'status':{'state':'inspect_with_pty_read'},'status_authoritative':False}


class OperatorClientContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.install=Entry('install-operator-user.py')
        cls.upgrade=Entry('upgrade-operator-user.py')

    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='operator-client-contract-')
        self.addCleanup(temporary.cleanup);self.directory=Path(temporary.name)
        self.hosts={'ai395':{'home':'/home/qq','uid':1000},'mac':{'home':'/Users/fixture-operator','uid':501}}
        self.config={'hosts':{name:{'remote_state_dir':row['home']+'/.local/state/operator-selected'} for name,row in self.hosts.items()}}
        self.fixture=ContractHTTP(self.hosts);self.addCleanup(self.fixture.close)
        self.client=self.fixture.client()

    def values(self,entry,number=0):
        return entry.report(self.hosts,self.config,self.directory/(entry.name+'.%d.json'%number))

    def guard(self):
        return self.upgrade.scope['require_idle_ptys'](self.client)

    def test_uid_requests_keep_persisted_identity_for_same_attempt(self):
        for entry in (self.install,self.upgrade):
            with self.subTest(entry=entry.name):
                values=self.values(entry);entry.persist(values)
                retained=json.loads(Path(values['a'].out).read_text())
                self.assertEqual(retained,values['report'])
                self.assertLess(entry.report_write.lineno,entry.uid_call.lineno)
                for host in self.hosts:
                    first=entry.request(entry.uid_call,values,self.client,host)
                    second=entry.request(entry.uid_call,values,self.client,host)
                    self.assertEqual(first['job']['id'],second['job']['id'])
                    self.assertTrue(second['reused'])
                    arguments=self.fixture.calls[-1][1]
                    self.assertEqual(arguments['idempotency_key'],retained['uid_probe_keys'][host])
                    self.assertEqual(arguments['executable'],'/usr/bin/id')
                    self.assertEqual(arguments['args'],['-u'])

    def test_new_attempts_and_hosts_receive_distinct_uid_keys(self):
        keys=[]
        for entry in (self.install,self.upgrade):
            for attempt in range(2):
                values=self.values(entry,attempt);entry.persist(values)
                for host in self.hosts:
                    entry.request(entry.uid_call,values,self.client,host)
                    keys.append(self.fixture.calls[-1][1]['idempotency_key'])
        self.assertEqual(len(keys),len(set(keys)))
        self.assertEqual(self.fixture.effects,8)

    def test_maximum_installer_host_name_stays_within_key_bound(self):
        host='h'*128;hosts={host:{'home':'/home/target','uid':1000}}
        config={'hosts':{host:{'remote_state_dir':'/home/target/state'}}}
        for entry in (self.install,self.upgrade):
            values=entry.report(hosts,config,self.directory/(entry.name+'.long.json'))
            key=values['report']['uid_probe_keys'][host]
            self.assertLessEqual(len(key.encode()),256);self.assertTrue(key.strip())

    def test_actual_http_client_preserves_missing_key_refusal(self):
        with self.assertRaisesRegex(AssertionError,'idempotency_key is mandatory'):
            self.client.call('process_start',{'host':'ai395','executable':'/usr/bin/id','args':['-u'],'timeout_seconds':15})
        self.assertEqual(self.fixture.effects,0)

    def test_changed_request_cannot_reuse_an_original_uid_key(self):
        values=self.values(self.install);self.install.persist(values)
        self.install.request(self.install.uid_call,values,self.client,'ai395')
        arguments=copy.deepcopy(self.fixture.calls[-1][1]);arguments['args']=['-g']
        with self.assertRaisesRegex(AssertionError,'different request'):
            self.client.call('process_start',arguments)
        self.assertEqual(self.fixture.effects,1)

    def test_optional_sudo_canary_key_replays_and_rejects_changed_request(self):
        path=ROOT/'tests/operator_acceptance.py'
        tree=ast.parse(path.read_text())
        main=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='main')
        branch=next(node for node in ast.walk(main) if isinstance(node,ast.If)
                    and isinstance(node.test,ast.Attribute) and node.test.attr=='sudo_smoke')
        values=[node.value for node in ast.walk(branch) if isinstance(node,ast.Assign)
                and isinstance(node.value,ast.Dict)
                and any(isinstance(item,ast.Constant) and item.value=='/usr/bin/sudo'
                        for item in node.value.values)]
        self.assertEqual(len(values),1)
        fixture=ContractHTTP({'operator':{'uid':1000,'home':'/contract-only'}})
        self.addCleanup(fixture.close);client=fixture.client()
        requests=[eval(compile(ast.Expression(values[0]),str(path),'eval'),{},
                       {'key':prefix,'target_dir':'/contract-only'}) for prefix in ('a'*32,'b'*32)]
        first=client.call('process_start',requests[0])
        again=client.call('process_start',requests[0])
        self.assertEqual(first['job']['id'],again['job']['id']);self.assertTrue(again['reused'])
        self.assertEqual(requests[0]['idempotency_key'],'a'*32+'-sudo')
        self.assertNotIn(requests[0]['idempotency_key'],('a'*32+'-shell','a'*32+'-restart'))
        self.assertLessEqual(len(requests[0]['idempotency_key'].encode()),256)
        self.assertEqual(requests[0]['args'],['-n','--','/usr/bin/id','-u'])
        changed={**requests[0],'args':['-n','--','/usr/bin/id','-g']}
        with self.assertRaisesRegex(AssertionError,'different request'):
            client.call('process_start',changed)
        second=client.call('process_start',requests[1])
        self.assertNotEqual(first['job']['id'],second['job']['id'])
        self.assertEqual(fixture.effects,2)

    def test_unicode_pty_requests_use_recorded_per_host_keys(self):
        values=self.values(self.upgrade);self.upgrade.persist(values)
        call=self.upgrade.call('pty_start')
        for host in self.hosts:
            first=self.upgrade.request(call,values,self.client,host)
            second=self.upgrade.request(call,values,self.client,host)
            self.assertEqual(first['session_id'],second['session_id']);self.assertTrue(second['reused'])
            self.assertEqual(self.fixture.calls[-1][1]['host'],host)
            self.assertEqual(self.fixture.calls[-1][1]['idempotency_key'],values['report']['unicode_pty_keys'][host])

    def test_empty_pty_inventory_admits_without_mutation(self):
        self.guard()
        self.assertEqual(self.fixture.calls,[('pty_list',{'limit':128})])

    def test_persistent_running_pty_is_refused_after_current_read(self):
        row=pty_row(1);self.fixture.rows=[row]
        self.fixture.observations[row['session_id']]={'host':row['host'],'session_id':row['session_id'],'status':{'state':'running'}}
        with self.assertRaisesRegex(RuntimeError,'active PTY'):self.guard()
        self.assertEqual([name for name,_ in self.fixture.calls],['pty_list','pty_read'])

    def test_unknown_pty_states_are_refused(self):
        row=pty_row(1);self.fixture.rows=[row]
        for state in ('launch_unknown','lost','wait_error','target_observation_unavailable',None):
            with self.subTest(state=state):
                self.fixture.observations[row['session_id']]={'host':row['host'],'session_id':row['session_id'],'status':{'state':state}}
                with self.assertRaisesRegex(RuntimeError,'not confirmed'):self.guard()

    def test_confirmed_exit_and_signal_admit_even_when_capture_is_incomplete(self):
        self.fixture.rows=[pty_row(1),pty_row(2)]
        for row,status in zip(self.fixture.rows,({'state':'exited','exit_code':0},{'state':'signalled','exit_code':None})):
            self.fixture.observations[row['session_id']]={'host':row['host'],'session_id':row['session_id'],'status':status,'output_complete':False}
        self.guard()
        self.assertEqual(len([x for x in self.fixture.calls if x[0]=='pty_read']),2)

    def test_non_authoritative_and_incomplete_exit_receipts_are_refused(self):
        row=pty_row(1);self.fixture.rows=[row]
        for authority,code in ((False,0),('true',0),(None,0),(True,None),(True,False)):
            with self.subTest(authority=authority,code=code):
                self.fixture.observations[row['session_id']]={'host':row['host'],'session_id':row['session_id'],
                    'status_authoritative':authority,'status':{'state':'exited','exit_code':code}}
                with self.assertRaises(RuntimeError):self.guard()

    def test_pty_read_must_return_original_host_and_session(self):
        row=pty_row(1);self.fixture.rows=[row]
        for host,identity in (('other',row['session_id']),(row['host'],'dpty-other')):
            self.fixture.observations[row['session_id']]={'host':host,'session_id':identity,'status':{'state':'exited','exit_code':0}}
            with self.assertRaisesRegex(RuntimeError,'original identity'):self.guard()

    def test_unavailable_target_read_refuses_upgrade(self):
        self.fixture.rows=[pty_row(1)];self.fixture.tool_error='pty_read'
        with self.assertRaisesRegex(AssertionError,'observation unavailable'):self.guard()

    def test_all_129_sessions_are_read_through_original_cursor(self):
        self.fixture.rows=[pty_row(i) for i in range(129)];self.guard()
        pages=[args for name,args in self.fixture.calls if name=='pty_list']
        reads=[args for name,args in self.fixture.calls if name=='pty_read']
        self.assertEqual(pages,[{'limit':128},{'limit':128,'after_session_id':self.fixture.rows[127]['session_id']}])
        self.assertEqual({x['session_id'] for x in reads},{x['session_id'] for x in self.fixture.rows})
        self.assertTrue(all(x['limit']==1 and x['raw_bytes'] is True for x in reads))
        self.assertTrue(all(name in ('pty_list','pty_read') for name,_ in self.fixture.calls))

    def test_running_or_unknown_session_on_second_page_is_refused(self):
        self.fixture.rows=[pty_row(i) for i in range(129)];row=self.fixture.rows[-1]
        for state in ('running','lost'):
            with self.subTest(state=state):
                self.fixture.calls.clear()
                self.fixture.observations[row['session_id']]={'host':row['host'],'session_id':row['session_id'],'status':{'state':state}}
                with self.assertRaises(RuntimeError):self.guard()
                self.assertEqual(len([x for x in self.fixture.calls if x[0]=='pty_list']),2)

    def test_invalid_or_nonadvancing_pty_pages_are_refused(self):
        one,two=pty_row(1),pty_row(2)
        cases=[
            [{'sessions':[],'has_more':True,'next_after_session_id':'dpty-absent'}],
            [{'sessions':[one],'has_more':True,'next_after_session_id':two['session_id']}],
            [{'sessions':[one],'has_more':False,'next_after_session_id':one['session_id']}],
            [{'sessions':[one],'has_more':'false','next_after_session_id':None}],
            [{'sessions':[one],'next_after_session_id':None}],
            [{'sessions':[two,one],'has_more':False,'next_after_session_id':None}],
            [{'sessions':[one,one],'has_more':False,'next_after_session_id':None}],
            [{'sessions':[pty_row(i) for i in range(129)],'has_more':False,'next_after_session_id':None}],
            [{'sessions':[one],'has_more':True,'next_after_session_id':one['session_id']},
             {'sessions':[one],'has_more':False,'next_after_session_id':None}],
            [{'sessions':[two],'has_more':True,'next_after_session_id':two['session_id']},
             {'sessions':[one],'has_more':False,'next_after_session_id':None}]]
        for number,pages in enumerate(cases):
            with self.subTest(case=number):
                self.fixture.pages=pages;self.fixture.page_number=0
                with self.assertRaises(RuntimeError):self.guard()


    def test_selected_hosts_have_no_main_or_controller_home_assumption(self):
        targets=self.upgrade.scope['configured_probe_targets'](self.hosts,self.config)
        self.assertEqual(set(targets),{'ai395','mac'})
        self.assertEqual(targets['ai395']['home'],'/home/qq')
        self.assertEqual(targets['mac']['home'],'/Users/fixture-operator')
        self.assertEqual(targets['mac']['remote_state_dir'],self.config['hosts']['mac']['remote_state_dir'])

    def test_incomplete_or_changed_target_configuration_is_refused(self):
        function=self.upgrade.scope['configured_probe_targets']
        for value in ({},{'hosts':{}},{'hosts':{'ai395':{}}}):
            with self.subTest(config=value):
                with self.assertRaises(RuntimeError):function(self.hosts,value)
        for field,value in (('home','relative'),('home','/home/../other'),('uid',True)):
            with self.subTest(field=field):
                hosts=copy.deepcopy(self.hosts);hosts['mac'][field]=value
                with self.assertRaises(RuntimeError):function(hosts,self.config)

    def test_restart_probes_keep_each_host_key_and_target_directory(self):
        values=self.values(self.upgrade);report=values['report'];persisted=[]
        def persist():
            self.upgrade.persist(values)
            persisted.append(json.loads(Path(values['a'].out).read_text()))
        self.upgrade.scope['start_restart_probes'](self.client,report,persist)
        self.assertEqual(set(report['restart_probes']),set(self.hosts))
        for host,record in report['restart_probes'].items():
            self.assertEqual(record['prepare_request']['cwd'],self.hosts[host]['home'])
            self.assertTrue(record['directory'].startswith(self.config['hosts'][host]['remote_state_dir']+'/'))
            self.assertEqual(record['start_request']['cwd'],record['directory'])
            self.assertEqual(record['start_request']['host'],host);self.assertIn('job_id',record)
            self.assertTrue(any(host in row['restart_probes'] and 'job_id' not in row['restart_probes'][host] for row in persisted))
        before=self.fixture.effects
        self.upgrade.scope['verify_restart_probes'](self.fixture.client(),report['restart_probes'])
        self.assertEqual(self.fixture.effects,before);self.assertEqual(before,4)

    def test_two_aliases_for_one_target_get_distinct_owned_directories(self):
        hosts={'first':{'home':'/home/same','uid':1000},'second':{'home':'/home/same','uid':1000}}
        config={'hosts':{name:{'remote_state_dir':'/home/same/state'} for name in hosts}}
        values=self.upgrade.report(hosts,config,self.directory/'aliases.json')
        fixture=ContractHTTP(hosts);self.addCleanup(fixture.close)
        self.upgrade.scope['start_restart_probes'](fixture.client(),values['report'],lambda:self.upgrade.persist(values))
        paths=[row['directory'] for row in values['report']['restart_probes'].values()]
        self.assertEqual(len(set(paths)),2)

    def test_new_restart_attempt_never_reuses_previous_probe(self):
        directories=[];keys=[]
        for number in range(2):
            values=self.values(self.upgrade,number)
            self.upgrade.scope['start_restart_probes'](self.client,values['report'],lambda:self.upgrade.persist(values))
            for row in values['report']['restart_probes'].values():
                directories.append(row['directory']);keys.append(row['start_request']['idempotency_key'])
        self.assertEqual(len(set(directories)),4);self.assertEqual(len(set(keys)),4)
        self.assertEqual(self.fixture.effects,8)

    def test_restart_requires_complete_output_and_exact_once_count(self):
        values=self.values(self.upgrade)
        self.upgrade.scope['start_restart_probes'](self.client,values['report'],lambda:self.upgrade.persist(values))
        probes=values['report']['restart_probes'];job=self.fixture.jobs[probes['ai395']['job_id']]
        job['complete']=False
        with self.assertRaisesRegex(RuntimeError,'complete'):
            self.upgrade.scope['verify_restart_probes'](self.client,probes)
        job['complete']=True
        for output in ('COUNT=2\n','COUNT=11\n','COUNT=1\nextra\n'):
            job['stdout']=output
            with self.assertRaisesRegex(RuntimeError,'exactly once'):
                self.upgrade.scope['verify_restart_probes'](self.client,probes)

    def test_directory_preparation_is_create_only_in_selected_owned_parent(self):
        parent=self.directory/'state';parent.mkdir(mode=0o700)
        target=parent/'upgrade-probe-test';code=self.upgrade.scope['PROBE_DIRECTORY_CODE']
        first=subprocess.run([sys.executable,'-I','-B','-c',code,str(target)],capture_output=True,text=True,timeout=10)
        self.assertEqual(first.returncode,0,first.stderr)
        self.assertEqual(json.loads(first.stdout),{'path':str(target),'uid':os.getuid()})
        self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o700)
        sentinel=target/'retained';sentinel.write_text('original')
        second=subprocess.run([sys.executable,'-I','-B','-c',code,str(target)],capture_output=True,text=True,timeout=10)
        self.assertNotEqual(second.returncode,0);self.assertEqual(sentinel.read_text(),'original')

    def test_directory_preparation_refuses_parent_alias(self):
        real=self.directory/'state';real.mkdir()
        alias=self.directory/'alias';alias.symlink_to(real,target_is_directory=True)
        target=alias/'upgrade-probe-test'
        result=subprocess.run([sys.executable,'-I','-B','-c',self.upgrade.scope['PROBE_DIRECTORY_CODE'],str(target)],
                              capture_output=True,text=True,timeout=10)
        self.assertNotEqual(result.returncode,0);self.assertFalse((real/target.name).exists())

    def test_upgrade_report_preserves_original_matrix_context_without_effects(self):
        values=self.values(self.upgrade)
        self.upgrade.persist(values)
        retained=json.loads(Path(values['a'].out).read_text())
        self.assertEqual(retained['operator_matrix'],
                         {'path':str(values['matrix_path']),
                          'input':values['matrix_pin'],'binding':values['binding']})
        self.assertEqual(retained,values['report'])
        self.assertEqual(self.fixture.calls,[])
        self.assertEqual(self.fixture.effects,0)


    def test_main_admission_and_persisted_keys_precede_service_changes(self):
        nodes=list(ast.walk(self.upgrade.main))
        checks=[n for n in nodes if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='require_idle_ptys']
        changes=[n for n in nodes if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)
                 and n.func.id=='atomic' and n.args and isinstance(n.args[0],ast.Name) and n.args[0].id=='unit']
        persists=[n for n in nodes if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='persist_probe_report']
        self.assertEqual(len(checks),1);self.assertLess(checks[0].lineno,min(n.lineno for n in changes))
        self.assertLess(min(n.lineno for n in persists),min(n.lineno for n in changes))
        outbound=[n for n in nodes if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
                  and n.func.attr=='call' and len(n.args)>1 and isinstance(n.args[1],ast.Dict)]
        for call in outbound:
            for key,value in zip(call.args[1].keys,call.args[1].values):
                if isinstance(key,ast.Constant) and key.value=='host':
                    self.assertFalse(isinstance(value,ast.Constant) and value.value=='main')


if __name__=='__main__':
    unittest.main()
