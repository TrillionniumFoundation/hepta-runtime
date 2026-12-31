"""Actual pinned manager/channel/session objects; replace only network boundaries.

No credentials, live provider, kernel allocation, execute request or private
scientific data is used.  The real KernelHttpManager.client property, real
KernelWebSocketClient and real WSSession are never replaced with test doubles.
"""
from __future__ import annotations
import argparse, hashlib, importlib.util, inspect, json, logging, os, resource
import signal, socket, sys, threading, time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

KID='11111111-1111-1111-1111-111111111111'
SID='22222222-2222-2222-2222-222222222222'
OTHER='33333333-3333-3333-3333-333333333333'
PINS={'runtime.py':'33e3daf0e2ccef3cfa94a1283e631f7da45b4310e91dc55de82e4b3cc9f005d0',
      'client.py':'3212adba1eb0c347c36773785d16ad34f7bb65d190314bef64410d4c12883bdc',
      'manager.py':'7dc2088193afacbe2ae25e9769bec92a2682c52df4590762c16422af837c6239',
      'wsclient.py':'97744a71e4c1290449ee85a922a5a538f86a2b108934966a76c3b028fa5a4a6d'}

def load(path,name,expected):
    raw=Path(path).read_bytes();assert hashlib.sha256(raw).hexdigest()==expected
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module
    exec(compile(raw,str(path),'exec'),module.__dict__)
    return module

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--candidate',required=True);p.add_argument('--candidate-sha256',required=True)
    p.add_argument('--baseline',required=True);p.add_argument('--baseline-sha256',required=True)
    p.add_argument('--provider-candidate',required=True);p.add_argument('--provider-sha256',required=True)
    p.add_argument('--dependency-root',required=True);p.add_argument('--dependency-manifest',required=True)
    p.add_argument('--dependency-manifest-sha256',required=True)
    p.add_argument('--result',required=True);a=p.parse_args()
    os.umask(0o077);os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    for r,v in [(resource.RLIMIT_CPU,(20,25)),(resource.RLIMIT_AS,(268435456,268435456)),
                (resource.RLIMIT_FSIZE,(4194304,4194304)),(resource.RLIMIT_NOFILE,(128,128)),
                (resource.RLIMIT_CORE,(0,0))]:resource.setrlimit(r,v)
    signal.alarm(40)
    start=time.monotonic();usage0=resource.getrusage(resource.RUSAGE_SELF)
    counters={'real_network_attempts':0,'execute_requests':0,'normal_execute_fixture_calls':0}
    def deny_network(*args,**kwargs):
        counters['real_network_attempts']+=1;raise AssertionError('REAL_NETWORK_FORBIDDEN')
    def deny_execute(*args,**kwargs):
        counters['execute_requests']+=1;raise AssertionError('EXECUTE_REQUEST_FORBIDDEN')
    socket.create_connection=deny_network;socket.socket.connect=deny_network
    import requests
    import jupyter_kernel_client as sdk
    import jupyter_kernel_client.manager as manager
    import jupyter_kernel_client.wsclient as ws
    from colab_cli.runtime import ColabRuntime
    from jupyter_client.session import Session
    subjects=[ColabRuntime,sdk.KernelClient,manager.KernelHttpManager,ws.KernelWebSocketClient]
    identities=[]
    for subject in subjects:
        path=Path(inspect.getsourcefile(subject));raw=path.read_bytes();digest=hashlib.sha256(raw).hexdigest()
        assert digest==PINS[path.name]
        identities.append({'path':str(path),'bytes':len(raw),'sha256':digest})
    session_path=Path(inspect.getsourcefile(Session));session_raw=session_path.read_bytes()
    identities.append({'path':str(session_path),'bytes':len(session_raw),'sha256':hashlib.sha256(session_raw).hexdigest()})
    candidate=load(a.candidate,'qualified_wire_session_candidate',a.candidate_sha256)
    baseline=load(a.baseline,'qualified_wire_session_baseline',a.baseline_sha256)
    manifest_raw=Path(a.dependency_manifest).read_bytes()
    assert hashlib.sha256(manifest_raw).hexdigest()==a.dependency_manifest_sha256
    dependency_manifest=json.loads(manifest_raw)
    assert len(dependency_manifest['files'])==34
    for name,entry in dependency_manifest['files'].items():
        assert Path(name).name==name
        body=(Path(a.dependency_root)/name).read_bytes()
        assert len(body)==entry['bytes'] and hashlib.sha256(body).hexdigest()==entry['sha256']
    sys.path.insert(0,a.dependency_root)
    sys.modules['fixed_kernel_connection']=candidate
    provider_module=load(a.provider_candidate,'qualified_session_provider',a.provider_sha256)
    cases=[]

    def case(name,mode='present',use_baseline=False,bind=True,cached=False,
             kernel=KID,session=SID,runtime_session=SID,provider=False):
        effects=[];events=[];transports=[];wire_started=threading.Event()
        def fetch(url,token=None,method='GET',**kwargs):
            effects.append(method);assert method=='GET'
            r=requests.Response();r.status_code=404 if mode=='missing' else 403 if mode=='forbidden' else 200
            if r.status_code!=200:r.raise_for_status()
            r._content=json.dumps({'id':OTHER if mode=='changed' else KID,'execution_state':'idle'}).encode()
            return r
        class Transport:
            def __init__(self,url,header=None,subprotocols=None,on_close=None,on_open=None,on_message=None):
                self.url=url;self.on_close=on_close;self.on_open=on_open;self.on_message=on_message
                self._closed=threading.Event();self._closed_once=False;transports.append(self)
            def run_forever(self,**kwargs):
                wire_started.set()
                if self.on_open:self.on_open(self)
                self._closed.wait(2)
            def close(self):
                self._closed.set()
                if not self._closed_once and self.on_close:self.on_close(self,1000,'fixture')
                self._closed_once=True
            def send(self,*args,**kwargs):
                counters['execute_requests']+=1;raise AssertionError('NO_MESSAGE_SEND_ALLOWED')
        guard=baseline if use_baseline else candidate
        runtime=ColabRuntime('https://example.invalid','fixture-token',kernel_id=KID,
                             session_id=runtime_session,session_name='fixture')
        error=None;client=None;binding_calls=[];snapshot={};provider_instance=None
        def normal_execute_fixture(runtime_object,code,**kwargs):
            counters['normal_execute_fixture_calls']+=1
            assert code=='fixture-wrapper' and kwargs['allow_stdin'] is False and kwargs['timeout']==690
            assert runtime_object._kernel_client._manager.client.session.session==SID
            return ['fixture-result']
        def initialize(channels,fixed):
            binding_calls.append(True)
            return guard.initialize_pinned_sdk_wire_session(channels,fixed)
        with patch.object(requests.sessions.Session,'request',deny_network), \
             patch.object(manager,'fetch',fetch), \
             patch.object(ws.websocket,'WebSocketApp',Transport), \
             patch.object(ColabRuntime,'execute_code',normal_execute_fixture if provider else deny_execute):
            try:
                if cached:
                    client=sdk.KernelClient(server_url='https://example.invalid',token='fixture-token',
                        kernel_id=KID,client_kwargs={'session':SID,'subprotocol':sdk.JupyterSubprotocol.DEFAULT})
                    client._own_kernel=False
                    channels=client._manager.client
                    candidate.initialize_pinned_sdk_wire_session(channels,SID)
                    channels.session.session=OTHER
                    runtime._kernel_client=client
                kwargs=dict(expected_kernel_id=kernel,expected_session_id=session,
                    client_factory=sdk.KernelClient,token_keyword='token',
                    subprotocol=sdk.JupyterSubprotocol.DEFAULT,emit=events.append)
                if not use_baseline and bind:kwargs['initialize_new_session']=initialize
                if provider:
                    provider_instance=provider_module.OfficialSDKProvider.__new__(provider_module.OfficialSDKProvider)
                    provider_instance.session=SimpleNamespace(url='https://example.invalid',token='fixture-token')
                    provider_instance.profile=SimpleNamespace(session_name='fixture',kernel_id=KID,session_id=SID)
                    provider_instance.runtime=None
                    assert provider_instance.execute({'wall_seconds':600},'fixture-wrapper',events.append)==['fixture-result']
                    runtime=provider_instance.runtime;client=runtime._kernel_client
                else:
                    client=guard.connect_existing_kernel(runtime,**kwargs)
                channels=client._manager.client
                assert type(channels) is ws.KernelWebSocketClient and type(channels.session) is ws.WSSession
                assert channels.session.session==SID and channels.session.bsession==SID.encode()
                assert channels.session.msg('kernel_info_request')['header']['session']==SID
                assert len(transports)==1 and wire_started.is_set()
                assert parse_qs(urlparse(transports[0].url).query)['session_id']==[SID]
                assert client.id==KID and runtime.kernel_id==KID and runtime.session_id==SID
                snapshot={'wire_url_session_id':SID,'header_session_id':SID,'client_session_id':SID,
                          'manager_property_is_actual':True,'channels_type_is_actual':True}
            except BaseException as exc:
                error={'class':type(exc).__name__,'code':getattr(exc,'code',None)}
            finally:
                if provider_instance is not None and provider_instance.runtime is not None:provider_instance.close()
                else:runtime.stop(shutdown_kernel=False)
                for transport in transports:transport.close()
        positive=name in ('bound_real_manager_channels_and_wire_session','normal_provider_uses_real_bound_wire_session')
        if positive:
            assert error is None and effects==['GET'] and len(binding_calls)==(0 if provider else 1)
        else:
            assert error is not None and not transports
        if use_baseline or not bind or cached:
            assert error['code']=='FIXED_CLIENT_SESSION_MISMATCH'
        if cached:assert not binding_calls
        assert 'POST' not in effects and 'DELETE' not in effects
        assert not [t for t in threading.enumerate() if t is not threading.main_thread()]
        cases.append({'name':name,'passed':True,'error':error,'mock_http_methods':effects,
                      'websocket_transports':len(transports),'initializer_calls':len(binding_calls),
                      'observation':events,'verified':snapshot})

    case('baseline_real_manager_reproduces_argument_loss',use_baseline=True)
    case('new_guard_without_explicit_initializer_still_rejects',bind=False)
    case('bound_real_manager_channels_and_wire_session')
    case('cached_session_mismatch_cannot_be_rebound',cached=True)
    case('missing_kernel_still_rejected',mode='missing')
    case('changed_kernel_still_rejected',mode='changed')
    case('http403_still_rejected',mode='forbidden')
    case('invalid_fixed_client_id_rejected',session='')
    case('runtime_client_id_mismatch_rejected',runtime_session=OTHER)
    case('normal_provider_uses_real_bound_wire_session',provider=True)

    def boundary(name,mutate,restore=lambda c,s:None,expected='WIRE_SESSION_INITIALIZATION_REQUIRES_FRESH_CHANNELS'):
        effects=[]
        def fetch(url,token=None,method='GET',**kwargs):
            effects.append(method);assert method=='GET';r=requests.Response();r.status_code=200
            r._content=json.dumps({'id':KID,'execution_state':'idle'}).encode();return r
        with patch.object(manager,'fetch',fetch),patch.object(requests.sessions.Session,'request',deny_network):
            client=sdk.KernelClient(server_url='https://example.invalid',token='fixture-token',kernel_id=KID)
            client._own_kernel=False;channels=client._manager.client;original_session=channels.session
            prior=original_session.session;error=None
            try:
                mutate(channels,original_session)
                candidate.initialize_pinned_sdk_wire_session(channels,SID)
            except BaseException as exc:error={'class':type(exc).__name__,'code':getattr(exc,'code',None)}
            finally:
                restore(channels,original_session);channels.session=original_session
                assert original_session.session==prior
                channels.stop_channels()
            assert error and error['code']==expected and effects==['GET']
            cases.append({'name':name,'passed':True,'error':error,'mock_http_methods':effects,
                          'prior_session_preserved':True,'manager_property_is_actual':True})
    boundary('socket_present_rejects_initialization',lambda c,s:setattr(c,'kernel_socket',object()),lambda c,s:setattr(c,'kernel_socket',None))
    boundary('thread_present_rejects_initialization',lambda c,s:setattr(c,'connection_thread',object()),lambda c,s:setattr(c,'connection_thread',None))
    boundary('connected_event_rejects_initialization',lambda c,s:c.connection_ready.set(),lambda c,s:c.connection_ready.clear())
    boundary('shutting_down_rejects_initialization',lambda c,s:setattr(c,'shutting_down',True),lambda c,s:setattr(c,'shutting_down',False))
    boundary('created_channel_rejects_initialization',lambda c,s:setattr(c,'_shell_channel',object()),lambda c,s:setattr(c,'_shell_channel',None))
    boundary('stdin_enabled_rejects_initialization',lambda c,s:setattr(c,'allow_stdin',True),lambda c,s:setattr(c,'allow_stdin',False))
    boundary('replacement_session_type_rejected',lambda c,s:setattr(c,'session',SimpleNamespace(session=SID)),expected='UNSUPPORTED_FRESH_SESSION_TYPE')
    assert len(cases)==17 and counters=={'real_network_attempts':0,'execute_requests':0,'normal_execute_fixture_calls':1}
    usage1=resource.getrusage(resource.RUSAGE_SELF)
    result={'schema':'hepta-fixed-wire-session-actual-sdk-qualification-v1','status':'ACTUAL_SDK_WIRE_SESSION_17_PASSED',
        'cases':cases,'counts':counters,'reviewed_sources':identities,
        'candidate_sha256':a.candidate_sha256,'baseline_sha256':a.baseline_sha256,
        'provider_candidate_sha256':a.provider_sha256,
        'dependency_manifest_sha256':a.dependency_manifest_sha256,
        'actual_manager_property_preserved':True,'actual_channels_preserved':True,
        'network_boundaries_replaced':['manager.fetch','websocket.WebSocketApp'],
        'no_science_request_replay':True,'live_provider_compatibility_proved':False,
        'production_files_modified':False,'wall_seconds':time.monotonic()-start,
        'cpu_self_seconds':usage1.ru_utime+usage1.ru_stime-usage0.ru_utime-usage0.ru_stime,
        'peak_rss_bytes':usage1.ru_maxrss*1024}
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    fd=os.open(a.result,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    print(json.dumps({'status':result['status'],'cases':len(cases),'result_bytes':len(raw),
        'result_sha256':hashlib.sha256(raw).hexdigest(),'candidate_sha256':a.candidate_sha256,
        'wall_seconds':result['wall_seconds'],'cpu_self_seconds':result['cpu_self_seconds'],
        'counts':counters,'live_provider_compatibility_proved':False},sort_keys=True),flush=True)

if __name__=='__main__':main()
