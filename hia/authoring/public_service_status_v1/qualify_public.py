#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify actual service MCP calls through a private real SSH listener."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shlex
import stat
import subprocess
import sys
import threading
import time
from unittest.mock import patch

SHA=lambda b:hashlib.sha256(b).hexdigest()
PIN=lambda p:{'bytes':p.stat().st_size,'sha256':SHA(p.read_bytes())}
CANON=lambda v:json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
HELPER_SHA='71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21'
ORIGINAL_SHA='39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'


class HelperObserver:
    def __init__(self,daemon_pid,manager_pidfile=None):
        self.daemon_pid=daemon_pid;self.records={};self.manager_records={}
        self.manager_pidfile=manager_pidfile;self.stop=threading.Event()
        self.thread=threading.Thread(target=self.watch,daemon=True)
    def watch(self):
        while not self.stop.is_set():
            states={}
            manager_pids=set()
            if self.manager_pidfile is not None:
                try:
                    manager_pids={int(line) for line in self.manager_pidfile.read_text().splitlines()
                                  if line.isdigit() and len(line)<=10}
                except OSError:pass
            for p in Path('/proc').iterdir():
                if not p.name.isdigit():continue
                try:
                    raw=(p/'stat').read_text();fields=raw[raw.rfind(')')+2:].split()
                    states[int(p.name)]=(int(fields[1]),fields[19],fields[0])
                except (OSError,ValueError,IndexError):pass
            for pid,(parent,start,state) in states.items():
                trail=set();ancestor=parent
                while ancestor in states and ancestor not in trail and ancestor!=self.daemon_pid:
                    trail.add(ancestor);ancestor=states[ancestor][0]
                if ancestor!=self.daemon_pid or (pid,start) in self.records:continue
                if pid in manager_pids:
                    self.manager_records.setdefault((pid,start),{'pid':pid,'start_time_ticks':start,
                        'observed_at':time.monotonic(),'owned_ssh_ancestor':self.daemon_pid})
                try:
                    if SHA((Path('/proc')/str(pid)/'exe').read_bytes())!=HELPER_SHA:continue
                    self.records[(pid,start)]={'pid':pid,'start_time_ticks':start,'observed_at':time.monotonic(),
                                               'actual_executable_sha256':HELPER_SHA}
                except OSError:pass
            self.stop.wait(.005)
    def start(self):self.thread.start()
    def alive(self,key):
        pid,start=key
        try:
            raw=(Path('/proc')/str(pid)/'stat').read_text();fields=raw[raw.rfind(')')+2:].split()
            return fields[19]==start
        except (OSError,IndexError):return False
    def close(self):
        self.stop.set();self.thread.join(timeout=5)
        if self.thread.is_alive():raise RuntimeError('service helper observer did not stop')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','runtime','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,mode=0o700,exist_ok=False)
    fixture=Path(__file__).with_name('retained_public_fixture')
    original_fixture=json.loads((fixture/'SOURCE.json').read_bytes())['source']
    assert PIN(fixture/'public_fixture.py')==original_fixture
    spec=importlib.util.spec_from_file_location('service_public_fixture',fixture/'public_fixture.py')
    f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
    class ServiceQuerySSH(f.PrivateSSH):
        """A disposable manager fixture holds only one exact test unit.

        All ordinary probes still execute the actual systemctl. The private
        SSH listener supplies this environment to both native and reference
        helpers; no configured account or system manager is changed.
        """
        def start(self):
            manager=self.folder/'manager';manager.mkdir(mode=0o700)
            self.private_tmp=self.folder/'remote-tmp';self.private_tmp.mkdir(mode=0o700)
            self.tmp_launcher=self.folder/'sshd-namespace.py'
            self.tmp_evidence=self.folder/'sshd-namespace.json'
            self.tmp_evidence.touch(mode=0o600)
            self.tmp_launcher.write_text('''from pathlib import Path
import json,os,subprocess,sys
source=Path(sys.argv[1]);evidence=Path(sys.argv[2]);uid=int(sys.argv[3])
original=sys.argv[4];command=sys.argv[5:]
assert os.geteuid()==0 and uid!=0
assert source.is_dir() and not source.is_symlink() and source.stat().st_uid==uid
namespace=os.readlink('/proc/self/ns/mnt');assert namespace!=original
subprocess.run(['/usr/bin/mount','--bind',str(source),'/tmp'],check=True)
assert os.stat('/tmp').st_dev==source.stat().st_dev and os.stat('/tmp').st_ino==source.stat().st_ino
evidence.write_text(json.dumps({'namespace':namespace,'original_namespace':original,
    'private_tmp':str(source),'public_tmp_unchanged':True,'argv':command},sort_keys=True)+'\\n')
os.execve(command[0],command,dict(os.environ))
''')
            self.tmp_launcher.chmod(0o600)
            self.manager_pidfile=manager/'owned-cancel-pids'
            program=manager/'systemctl'
            program.write_text('#!/bin/sh\nfor unit in "$@"; do\n'
                '  if [ "$unit" = "hia-native-748d-cancel.service" ]; then\n'
                '    printf "%s\\n" "$$" >> '+shlex.quote(str(self.manager_pidfile))+'\n'
                '    exec /bin/sleep 30\n  fi\ndone\nexec /usr/bin/systemctl "$@"\n')
            program.chmod(0o700)
            self.force=manager/'ssh-environment'
            self.force.write_text('#!/bin/sh\nexport PATH='+shlex.quote(str(manager)+':/usr/bin:/bin')
                +'\nexec /bin/sh -c "$SSH_ORIGINAL_COMMAND"\n')
            self.force.chmod(0o700)
            self.environment_installed=False
            original_popen=subprocess.Popen
            def private_daemon(argv,*args,**kwargs):
                if [str(x) for x in argv[:6]]==['/usr/bin/sudo','-n','/usr/sbin/sshd','-D','-e','-f']:
                    assert len(argv)==7 and Path(argv[6])==self.config
                    argv=['/usr/bin/sudo','-n','/usr/bin/unshare','--mount','--propagation','private',
                          '--fork','/usr/bin/python3','-I','-S','-B',str(self.tmp_launcher),
                          str(self.private_tmp),str(self.tmp_evidence),str(self.user.pw_uid),
                          os.readlink('/proc/self/ns/mnt'),'/usr/sbin/sshd','-D','-e','-f',str(self.config)]
                return original_popen(argv,*args,**kwargs)
            with patch.object(f.subprocess,'Popen',private_daemon):
                super().start()
            assert json.loads(self.tmp_evidence.read_bytes())['private_tmp']==str(self.private_tmp)
        def run(self,argv,timeout=30):
            if len(argv)>4 and str(argv[2])=='/usr/sbin/sshd' and argv[3]=='-t':
                assert not self.environment_installed
                with self.config.open('a') as stream:stream.write('\nForceCommand '+str(self.force)+'\n')
                self.environment_installed=True
            return super().run(argv,timeout)
    report={'schema':'hepta.runtime.public-service-status.actual-public.v1','status':'RUNNING',
            'public_route_qualified':False,'darwin_qualified':False,'whole_runtime_replaced':False,
            'operations':[],'cleanup_errors':[],'qualifier':PIN(Path(__file__)),'fixture':original_fixture}
    client=ssh=observer=None
    def save():f.write_json(out/'RESULT.json',report)
    def rpc(name,arguments,expect_success=True):
        call_id=client.next_id;client.next_id+=1
        client.send({'jsonrpc':'2.0','id':call_id,'method':'tools/call','params':{'name':name,'arguments':arguments}})
        answer=client.receive(call_id,45)
        event={'name':name,'arguments':arguments,'response':answer};report['operations'].append(event);save()
        if expect_success:
            assert 'result' in answer and answer['result'].get('isError') is not True,answer
            texts=[x['text'] for x in answer['result'].get('content',[]) if x.get('type')=='text']
            assert len(texts)==1,answer
            return texts[0]
        return answer
    def reference(names,label):
        original=a.runtime/'src/mcp/runtime/service_inspect.py'
        assert SHA(original.read_bytes())==ORIGINAL_SHA
        command=['/usr/bin/ssh','-T','-o','BatchMode=yes','-o','ConnectTimeout=8',
            '-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no',ssh.target,
            'python3 -c '+shlex.quote(original.read_text())]
        packet=CANON({'platform':'linux','services':names})
        invocation=ssh.command(command,'reference-'+label)
        process=subprocess.run(invocation,input=packet,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                               env=ssh.environment,timeout=25)
        (out/('reference-'+label+'.stdout')).write_bytes(process.stdout)
        (out/('reference-'+label+'.stderr')).write_bytes(process.stderr)
        assert process.returncode==0,(process.returncode,process.stderr)
        value=json.loads(process.stdout)
        return json.dumps(value,sort_keys=True,ensure_ascii=False,indent=2)
    try:
        built=json.loads((a.build/'construction.json').read_bytes());binary=Path(built['elf_path'])
        assert PIN(binary)==built['elf'] and built['embedded_service_helper']['sha256']==HELPER_SHA
        report['public_elf']=built['elf'];report['construction']=PIN(a.build/'construction.json')
        private=out/'private';private.mkdir(mode=0o700)
        ssh=ServiceQuerySSH(private)
        ssh.environment={'HOME':ssh.user.pw_dir,'USER':ssh.user.pw_name,'LOGNAME':ssh.user.pw_name,
            'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C','SHELL':'/bin/sh','TMPDIR':str(private)}
        ssh.start()
        config=json.loads(f.CONFIG.read_bytes())
        assert SHA(f.CONFIG.read_bytes())==f.CONFIG_SHA and SHA(f.CONTROLLER.read_bytes())==f.CONTROLLER_SHA
        config['state_dir']=str(private/'controller-state')
        config['controller_workspace_roots'].append(str(private))
        host=config['hosts']['public_native'];host['ssh_target']=ssh.target
        host['remote_state_dir']=str(private/'owner-state')
        host['allowed_read_path_prefixes'].append(str(private))
        host['allowed_write_path_prefixes'].append(str(private))
        # The independently enabled HIA Worker keeps its original executing
        # host. A separate configured reader alias proves service authority
        # without violating that existing startup contract.
        reader=json.loads(json.dumps(host))
        reader['allow_execute']=False;reader['allow_write']=False;reader['allow_pty']=False
        reader['remote_state_dir']=str(private/'reader-state')
        config['hosts']['service_reader']=reader
        config['hia_worker']['state_root']=str(private/'worker-state')
        for name in ('controller-state','owner-state','worker-state','reader-state'):(private/name).mkdir(mode=0o700)
        config_path=private/'runtime-config.json';f.write_json(config_path,config);config_path.chmod(0o600)
        report['config']=PIN(config_path);report['read_query_with_execute_write_pty_disabled']=True
        # Catalog presence is configuration-dependent. Compare the complete
        # actual retained catalog on these same bytes, not its 136 declarations.
        prior_manifest=f.PRIOR/'public-current-catalog-v4-build/build/public-task-batch-extract/manifest.json'
        assert PIN(prior_manifest)==built['prior_manifest']
        prior_meta=json.loads(prior_manifest.read_bytes())
        prior_binary=prior_manifest.parent/prior_meta['elf']
        assert PIN(prior_binary)==built['prior_loaded_elf']
        prior_out=out/'prior-catalog';prior_out.mkdir(mode=0o700)
        prior_client=f.PublicClient(ssh.command([str(prior_binary),'--runtime-config',str(config_path)],
            'prior-catalog'),prior_out,ssh.environment)
        try:
            prior_client.send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{
                'protocolVersion':'2024-11-05','capabilities':{},'clientInfo':{'name':'service-prior-catalog','version':'1'}}})
            assert 'result' in prior_client.receive(1,30)
            prior_client.send({'jsonrpc':'2.0','method':'notifications/initialized'})
            prior_client.send({'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})
            prior_listing=prior_client.receive(2,30)
        finally:
            prior_cleanup=prior_client.close()
            assert not prior_cleanup,prior_cleanup
        command=['/usr/bin/strace','-f','-qq','-s','4096','-e','trace=execve,execveat,kill,wait4,waitid',
                 '-o',str(out/'public-exec.trace'),str(binary),'--runtime-config',str(config_path),
                 '--hia-controller-manifest',str(f.CONTROLLER),'--hia-controller-sha256',f.CONTROLLER_SHA]
        client=f.PublicClient(ssh.command(command,'service-public'),out,ssh.environment)
        observer=HelperObserver(ssh.daemon_pid,ssh.manager_pidfile);observer.start()
        client.send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2024-11-05',
            'capabilities':{},'clientInfo':{'name':'service-native-qualification','version':'1'}}})
        initialized=client.receive(1,30);assert 'result' in initialized,initialized
        client.send({'jsonrpc':'2.0','method':'notifications/initialized'})
        client.send({'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})
        listing=client.receive(2,30);names=[x['name'] for x in listing['result']['tools']]
        assert listing==prior_listing,'complete retained catalog changed'
        assert len(names)==len(set(names)) and 'service_status' in names and set(f.TOOLS)<=set(names)
        report['catalog_count']=len(names);report['complete_catalog_matches_prior_native']=True;save()
        services=['hia-native-748d-public-missing.service','hia-native-748d-other-missing.service']
        expected=reference(services,'missing')
        actual=rpc('service_status',{'host':'service_reader','services':services})
        assert actual==expected,(actual,expected)
        report['exact_original_public_text']=True;save()
        for arguments,needle in (({'host':'missing','services':[]},'unknown host'),
                ({'host':'service_reader','services':[]},'services must contain 1..64 exact names'),
                ({'host':'service_reader','services':['bad/name']},'invalid service name `bad/name`'),
                ({'host':'service_reader','services':['中文']},'invalid service name `中文`'),
                ({'host':'service_reader','services':None},'expected a sequence'),
                ({'host':'service_reader','services':[],'unknown':1},'unknown field `unknown`')):
            answer=rpc('service_status',arguments,False)
            assert ('error' in answer or answer.get('result',{}).get('isError') is True),answer
            assert needle in json.dumps(answer,ensure_ascii=False),answer
        health=json.loads(rpc('host_health',{'host':'service_reader'}))
        report['retained_host_health']=health;save()
        ids=[]
        for tool,arguments in (('service_status',{'host':'service_reader','services':services}),
                               ('host_health',{'host':'service_reader'})):
            call_id=client.next_id;client.next_id+=1;ids.append(call_id)
            client.send({'jsonrpc':'2.0','id':call_id,'method':'tools/call','params':{'name':tool,'arguments':arguments}})
        for call_id in ids:
            answer=client.receive(call_id,45)
            assert 'result' in answer and answer['result'].get('isError') is not True,answer
            report['operations'].append({'concurrent_id':call_id,'response':answer})
        report['service_health_concurrent']=True;save()
        seen=set(observer.records)
        call_id=client.next_id;client.next_id+=1
        client.send({'jsonrpc':'2.0','id':call_id,'method':'tools/call',
            'params':{'name':'service_status','arguments':{'host':'service_reader',
                'services':['hia-native-748d-cancel.service']*3}}})
        deadline=time.monotonic()+10;active=[]
        while time.monotonic()<deadline:
            active=[key for key in set(observer.records)-seen if observer.alive(key)]
            if active and observer.manager_records:break
            time.sleep(.005)
        assert active and observer.manager_records,'no actual helper and owned blocking manager were observed'
        report['cancel_actual_helpers']=[observer.records[key] for key in active];save()
        client.send({'jsonrpc':'2.0','method':'notifications/cancelled',
            'params':{'requestId':call_id,'reason':'owned service cancellation qualification'}})
        time.sleep(.15)
        assert any(observer.alive(key) for key in active),'context notification unexpectedly destroyed the handler'
        report['context_notification_keeps_original_future']=True
        closed_at=time.monotonic()
        errors=client.close();public_returncode=client.process.returncode;client=None
        assert not errors,errors
        assert public_returncode==0,public_returncode
        deadline=time.monotonic()+10
        while any(observer.alive(key) for key in active) and time.monotonic()<deadline:time.sleep(.02)
        assert not any(observer.alive(key) for key in active),'original helper remained after public EOF'
        managers=set(observer.manager_records)
        assert managers and not any(observer.alive(key) for key in managers),'owned manager remained after future drop'
        report['cancel_actual_managers']=[observer.manager_records[key] for key in managers]
        report['public_eof_seconds']=time.monotonic()-closed_at
        assert report['public_eof_seconds']<12,'the helper aggregate deadline cannot substitute for future destruction'
        report['public_returncode']=public_returncode
        report['public_eof_cancel_confirmed_reap']=True
        report['native_helper_observations']=list(observer.records.values())
        assert report['native_helper_observations']
        assert PIN(config_path)==report['config']
        report['status']='ACTUAL_PUBLIC_LINUX_PASS';report['public_route_qualified']=True
    except BaseException as error:
        report['status']='HOLD';report['failure']=type(error).__name__+': '+str(error)
        raise
    finally:
        if observer is not None:observer.close()
        if client is not None:report['cleanup_errors']+=client.close()
        if ssh is not None:
            report['cleanup_errors']+=ssh.close()
            report['account_configuration_after']=ssh.account_configuration()
            assert ssh.account_configuration()==ssh.before
        if report['cleanup_errors']:
            report['status']='HOLD';report['public_route_qualified']=False
        save()
        print(json.dumps({k:report[k] for k in ('status','public_route_qualified','darwin_qualified','cleanup_errors')},sort_keys=True),flush=True)


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
