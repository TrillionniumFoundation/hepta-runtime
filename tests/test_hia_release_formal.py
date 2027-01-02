#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Temporary-source controls; no Core proof, privileged command or HIA image runs."""
import copy
import ctypes
from contextlib import ExitStack,contextmanager
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shlex
import signal
import stat
import subprocess
import sysconfig
import time
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
formal=module('hia_formal_source_controls',ROOT/'scripts/hia_release_formal.py')
fixture=module('hia_bundle_source_fixtures',ROOT/'tests/test_hia_release_bundle.py')
release=formal.release


class FormalSourceControls(unittest.TestCase):
    write=fixture.ReleaseSourceControls.write
    git=fixture.ReleaseSourceControls.git
    initialize=fixture.ReleaseSourceControls.initialize
    commit=fixture.ReleaseSourceControls.commit
    source=fixture.ReleaseSourceControls.source

    def setUp(self):
        fixture.ReleaseSourceControls.setUp(self)
        self.write(self.runtime/'scripts/hia_release_formal_owner.py',(ROOT/'scripts/hia_release_formal_owner.py').read_bytes())
        self.workflow={'name':'Inert source fixture','on':['push','pull_request','workflow_dispatch'],
                       'permissions':{'contents':'read'},'jobs':{}}
        for name,(count,budget) in formal.PROFILES.items():
            steps=[{'uses':'actions/checkout@v4','with':{'ref':'${{ '+formal.HEAD_EXPRESSION+' }}'}},
                   {'uses':'actions/setup-python@v5','with':{'python-version':'3.14'}}]
            for i in range(count):
                steps.append({'name':'Original inert step '+str(i),'run':"printf 'original inert fixture\\n'\n",
                              'env':{'HIA_EXPECTED_HEAD':'${{ '+formal.HEAD_EXPRESSION+' }}'}})
            steps.append({'name':'Original outputs','if':'always()','uses':'actions/upload-artifact@v4',
                          'with':{'name':name+'-${{ '+formal.HEAD_EXPRESSION+' }}-${{ github.run_attempt }}',
                                  'if-no-files-found':'error','retention-days':7,
                                  'path':'${{ runner.temp }}/proof-'+name+'/\n${{ runner.temp }}/checker-'+name+'/installation.json\n'}})
            self.workflow['jobs'][name]={'runs-on':'ubuntu-latest','timeout-minutes':budget,'steps':steps}
        self.rebind_fixture()

    def rebind_fixture(self,raw=None):
        if raw is None:raw=release.canonical(self.workflow)
        self.write(self.core/'.github/workflows/hia-formal.yml',raw)
        self.core_sha,self.core_tree=self.commit(self.core)
        selected=json.loads((self.runtime/release.CONTRACT).read_bytes())
        selected['core'].update(commit=self.core_sha,tree=self.core_tree)
        self.write(self.runtime/release.CONTRACT,release.canonical(selected))
        selected=json.loads((ROOT/formal.CONTRACT).read_bytes())
        selected['core_commit']=self.core_sha;selected['workflow'].update(release.pin(raw))
        self.write(self.runtime/formal.CONTRACT,release.canonical(selected))
        self.runtime_sha,self.runtime_tree=self.commit(self.runtime)
        self.github['GITHUB_SHA']=self.runtime_sha
        with patch.dict(os.environ,self.github):
            self.context=release.workflow_context(self.runtime_sha)
        self.selected=formal.load_plan(self.runtime,self.core)
        self.before=self.source()

    def profile_fixture(self,profile='selected-heap-models',parent=None):
        if parent is None:
            parent=self.root/'downloads';parent.mkdir(exist_ok=True)
        directory=parent/formal.artifact_name(profile,self.context);directory.mkdir()
        plan=self.selected['profiles'][profile];temp=Path('/tmp/original-formal-'+profile)
        self.write(directory/'original-workflow.yml',self.selected['workflow_raw'])
        self.write(directory/'selection.json',self.selected['contract_raw'])
        source=release.canonical(self.before)
        self.write(directory/'source-before.json',source);self.write(directory/'source-after.json',source)
        steps=[]
        for step in plan['steps']:
            number=format(step['index'],'03d');script='steps/'+number+'.sh'
            stdout='logs/'+number+'.stdout';stderr='logs/'+number+'.stderr'
            raw=formal.expand(step['run'],self.core_sha,temp,'1').encode()
            self.write(directory/script,raw);self.write(directory/stdout,b'inert original\n');self.write(directory/stderr,b'')
            steps.append({'index':step['index'],'name':step['name'],'run':release.pin(raw),
                'env':{k:formal.expand(v,self.core_sha,temp,'1') for k,v in step['env'].items()},
                'script':script,'stdout':stdout,'stderr':stderr,'returncode':0,'elapsed_seconds':0.001,
                'interrupted':False,'error':None,'leader_reaped':True,'group_remaining':False,'observed_echild':True})
            steps[-1]['owner']=self.owner_fixture(directory,steps[-1],temp/'release-formal'/profile)
        for root in plan['output_roots']:
            name=root+'/report.json' if plan['output_kinds'][root]=='directory' else root
            self.write(directory/'proof'/name,b'{"test_fixture":true,"full_language_formally_proved":false}\n',0o600)
        report={'schema':formal.SCHEMA,'profile':profile,'status':'PASS','workflow':self.context,
                'formal_selection':release.pin(self.selected['contract_raw']),
                'core_workflow':release.pin(self.selected['workflow_raw']),
                'source_before':release.pin(source),'source_after':release.pin(source),
                'source_summary':{k:{n:v[n] for n in ('commit','tree')} for k,v in self.before['sources'].items()},
                'runner_temp':str(temp),'evidence_directory':str(temp/'release-formal'/profile),
                'timeout_minutes':plan['timeout_minutes'],'steps':steps,'output_roots':plan['output_roots'],
                'retention':{'retained':plan['output_roots'],'missing':[]},
                'files':formal.relative_files(directory),'elapsed_seconds':1.0,'interrupted_signals':[],
                'receipt_authorizes_execution':False,'full_language_formally_proved':False,'error':None}
        self.write(directory/'receipt.json',release.canonical(report),0o600)
        return directory

    def owner_fixture(self,directory,row,original_output):
        number=format(row['index'],'03d')
        paths={key:'owners/'+number+suffix for key,suffix in
               (('request','.request.json'),('receipt','.json'),('stdout','.stdout'),('stderr','.stderr'))}
        implementation={'path':str(ROOT/'scripts/hia_release_formal_owner.py'),
                        **release.pin((ROOT/'scripts/hia_release_formal_owner.py').read_bytes())}
        request={'schema':'hepta.runtime.release-formal-step-owner.v1',
            'command':['/usr/bin/bash','-e',str(original_output/row['script'])],'cwd':str(self.core),
            'script':{'path':str(original_output/row['script']),**row['run']},
            'streams':{key:{'fd':fd,'dev':0,'ino':fd,'mode':stat.S_IFREG|0o600,'size':0,'nlink':1}
                       for key,fd in (('stdout',3),('stderr',4))},
            'parent_pid':900,'started_ns':1000000000,'deadline_ns':61000000000,'cleanup_seconds':3,
            'implementation':implementation,'receipt_path':str(original_output/paths['receipt'])}
        request_raw=release.canonical(request);self.write(directory/paths['request'],request_raw,0o600)
        child={'pid':1001,'ppid':1000,'pgid':1000,'sid':1000,'start_ticks':7}
        report={'schema':request['schema'],'status':'OWNED_FORMAL_STEP_COMPLETED','supervisor_pid':1000,'parent_pid':900,
                'qualification_pid':1001,'qualification_started':True,'returncode':0,'exit_observed_before_deadline':True,
                'timed_out':False,'interrupted_signals':[],'subreaper_enabled':True,'event_overflow':False,
                'direct_and_adopted_children':[child],'owner_error':None,'historical_descendant_inventory_complete':False,
                'receipt_authorizes_execution':False,
                'events':[{'kind':'qualification_started','monotonic_ns':1000000001,'pid':1001},
                          {'kind':'owned_child_observed','monotonic_ns':1000000002,**child},
                          {'kind':'qualification_exit_observed','monotonic_ns':1000000003,'pid':1001,'si_code':os.CLD_EXITED,'si_status':0},
                          {'kind':'owned_child_reaped','monotonic_ns':1000000004,'pid':1001,'start_ticks':7,'returncode':0}],
                'cleanup':{'complete':True,'observed_echild':True,'leader_reaped':True,'deadline_exceeded':False,
                           'errors':[],'remaining_direct_children':[],'elapsed_ns':1},
                'request_sha256':release.pin(request_raw)['sha256'],'implementation':implementation,
                'script':request['script'],'deadline_ns':request['deadline_ns'],'cleanup_seconds':3}
        raw=release.canonical(report);self.write(directory/paths['receipt'],raw,0o600)
        for name in ('stdout','stderr'):self.write(directory/paths[name],b'',0o600)
        return {**paths,'supervisor_pid':1000,'supervisor_returncode':0,
                'request_pin':release.pin(request_raw),'receipt_pin':release.pin(raw)}


    def admit(self,directory,profile='selected-heap-models'):
        return formal.admit_profile(self.selected,profile,directory,self.before,self.context)

    def rewrite(self,directory,mutate,refresh=False):
        report=json.loads((directory/'receipt.json').read_bytes());mutate(report)
        if refresh:
            report['files']={k:v for k,v in formal.relative_files(directory).items() if k!='receipt.json'}
        self.write(directory/'receipt.json',release.canonical(report),0o600)

    def test_all_original_profiles_and_step_counts_are_closed(self):
        self.assertEqual({n:(len(p['steps']),p['timeout_minutes']) for n,p in self.selected['profiles'].items()},
                         formal.PROFILES)
        self.assertEqual(sum(len(p['steps']) for p in self.selected['profiles'].values()),36)
        self.assertFalse(self.selected['contract']['full_language_formally_proved'])

    def test_exact_legacy_and_filtered_yaml_triggers_keep_original_plans(self):
        import yaml
        original=copy.deepcopy(self.workflow);plans=copy.deepcopy(self.selected['profiles'])
        triggers=[['push','pull_request','workflow_dispatch'],
                  {'push':{'branches-ignore':['codex/hia-checked-shift-coordinator-vm39-a79e-r1']},
                   'pull_request':None,'workflow_dispatch':None}]
        for trigger in triggers:
            with self.subTest(trigger=trigger):
                self.workflow=copy.deepcopy(original);self.workflow['on']=copy.deepcopy(trigger)
                raw=yaml.safe_dump(self.workflow,sort_keys=False).encode('utf-8')
                parsed=formal.parse_workflow(raw)
                self.assertEqual(parsed,self.workflow)
                self.rebind_fixture(raw)
                self.assertEqual(self.selected['workflow_raw'],raw)
                self.assertEqual(self.selected['contract']['workflow'],
                                 {'path':'.github/workflows/hia-formal.yml',**release.pin(raw)})
                self.assertEqual(self.selected['profiles'],plans)
                self.assertEqual(parsed['jobs'],original['jobs'])
                self.assertEqual(parsed['permissions'],{'contents':'read'})
                self.assertEqual({name:(len(plan['steps']),plan['timeout_minutes'])
                                  for name,plan in self.selected['profiles'].items()},formal.PROFILES)

    def test_only_the_two_exact_formal_trigger_shapes_are_admitted(self):
        import yaml
        branch='codex/hia-checked-shift-coordinator-vm39-a79e-r1'
        filtered={'push':{'branches-ignore':[branch]},'pull_request':None,'workflow_dispatch':None}
        bad=[None,True,'push',[],{},['push','pull_request'],
             ['pull_request','push','workflow_dispatch'],
             ['push','pull_request','workflow_dispatch','schedule'],
             {'push':None,'pull_request':None,'workflow_dispatch':None}]
        for value in ({},[],True,{'branches':[branch]},
                      {'branches-ignore':[]},{'branches-ignore':branch},
                      {'branches-ignore':[branch,branch]},
                      {'branches-ignore':[branch,'main']},
                      {'branches-ignore':['codex/*']},
                      {'branches-ignore':[branch+'-other']},
                      {'branches-ignore':[False]},
                      {'branches-ignore':[branch],'paths':['**']}):
            item=copy.deepcopy(filtered);item['push']=value;bad.append(item)
        for name in ('pull_request','workflow_dispatch'):
            item=copy.deepcopy(filtered);del item[name];bad.append(item)
            for value in ({},False,[],{'inputs':{}}):
                item=copy.deepcopy(filtered);item[name]=value;bad.append(item)
        for name,value in (('schedule',[]),('pull_request_target',None),('workflow_call',None)):
            item=copy.deepcopy(filtered);item[name]=value;bad.append(item)
        original=copy.deepcopy(self.workflow)
        for index,trigger in enumerate(bad):
            with self.subTest(index=index,trigger=trigger):
                self.workflow=copy.deepcopy(original);self.workflow['on']=copy.deepcopy(trigger)
                raw=yaml.safe_dump(self.workflow,sort_keys=False).encode('utf-8')
                self.assertEqual(formal.parse_workflow(raw),self.workflow)
                with self.assertRaisesRegex(ValueError,'complete original formal workflow required'):
                    self.rebind_fixture(raw)

    def test_both_trigger_shapes_still_require_full_workflow_bytes_before_parse(self):
        import yaml
        original=copy.deepcopy(self.workflow)
        triggers=[['push','pull_request','workflow_dispatch'],
                  {'push':{'branches-ignore':['codex/hia-checked-shift-coordinator-vm39-a79e-r1']},
                   'pull_request':None,'workflow_dispatch':None}]
        for trigger in triggers:
            with self.subTest(trigger=trigger):
                self.workflow=copy.deepcopy(original);self.workflow['on']=copy.deepcopy(trigger)
                raw=yaml.safe_dump(self.workflow,sort_keys=False).encode('utf-8')
                self.rebind_fixture(raw)
                self.write(self.core/'.github/workflows/hia-formal.yml',raw+b'\n')
                with patch.object(formal,'parse_workflow',side_effect=AssertionError('must refuse before parser')) as parser:
                    with self.assertRaisesRegex(ValueError,'workflow bytes differ'):
                        formal.load_plan(self.runtime,self.core)
                parser.assert_not_called()

    def test_both_trigger_shapes_keep_actions_budgets_and_unconditional_steps_closed(self):
        import yaml
        original=copy.deepcopy(self.workflow)
        triggers=[['push','pull_request','workflow_dispatch'],
                  {'push':{'branches-ignore':['codex/hia-checked-shift-coordinator-vm39-a79e-r1']},
                   'pull_request':None,'workflow_dispatch':None}]
        mutations=[('platform',lambda w:w['jobs']['formal'].update({'runs-on':'self-hosted'})),
                   ('budget',lambda w:w['jobs']['formal'].update({'timeout-minutes':16})),
                   ('budget-bool',lambda w:w['jobs']['formal'].update({'timeout-minutes':True})),
                   ('checkout',lambda w:w['jobs']['formal']['steps'][0].update({'uses':'actions/checkout@v3'})),
                   ('checkout-ref',lambda w:w['jobs']['formal']['steps'][0]['with'].update({'ref':'${{ github.sha }}'})),
                   ('setup',lambda w:w['jobs']['formal']['steps'][1].update({'uses':'actions/setup-python@v4'})),
                   ('python',lambda w:w['jobs']['formal']['steps'][1]['with'].update({'python-version':'3.14.10'})),
                   ('conditional',lambda w:w['jobs']['formal']['steps'][2].update({'if':'always()'})),
                   ('shell',lambda w:w['jobs']['formal']['steps'][2].update({'shell':'python'})),
                   ('upload',lambda w:w['jobs']['formal']['steps'][-1].update({'uses':'actions/upload-artifact@v3'})),
                   ('retention',lambda w:w['jobs']['formal']['steps'][-1]['with'].update({'retention-days':6})),
                   ('extra-job',lambda w:w['jobs'].update({'other':copy.deepcopy(w['jobs']['formal'])}))]
        for trigger in triggers:
            for label,mutate in mutations:
                with self.subTest(trigger=trigger,mutation=label):
                    self.workflow=copy.deepcopy(original);self.workflow['on']=copy.deepcopy(trigger);mutate(self.workflow)
                    raw=yaml.safe_dump(self.workflow,sort_keys=False).encode('utf-8')
                    self.assertEqual(formal.parse_workflow(raw),self.workflow)
                    with self.assertRaises(ValueError):self.rebind_fixture(raw)

    def test_yaml_duplicate_alias_merge_and_unsafe_tag_are_rejected(self):
        for raw in (b'a: 1\na: 2\n',b'a: {b: 1, b: 2}\n',b'a: &x [1]\nb: *x\n',
                    b'a: {<<: {b: 1}}\n',b'!!python/object/apply:os.system ["false"]\n'):
            with self.subTest(raw=raw),self.assertRaises(Exception):formal.parse_workflow(raw)
        self.assertEqual(formal.parse_workflow(b'on: [push]\n'),{'on':['push']})

    def test_unknown_expressions_cannot_read_other_context(self):
        for value in ('${{ secrets.TOKEN }}','${{ github.sha }}','${{ runner.temp }',
                      '${{ matrix.profile }}','literal }} suffix'):
            with self.subTest(value=value),self.assertRaises(ValueError):
                formal.expand(value,self.core_sha,Path('/tmp/original'),'1')
        self.assertEqual(formal.expand('${{ '+formal.HEAD_EXPRESSION+' }}',self.core_sha,Path('/tmp/original'),'1'),
                         self.core_sha)

    def test_actual_parser_dependency_must_match_the_fixed_contract(self):
        import yaml
        with patch.object(yaml,'__version__','6.0.1'),self.assertRaisesRegex(ValueError,'PyYAML 6.0.3'):
            formal.parse_workflow(b'on: [push]\n')

    def test_project_bytecode_cannot_replace_actual_bundle_source(self):
        directory=self.root/'bytecode-fixture';directory.mkdir()
        helper=directory/'hia_release_formal.py';bundle=directory/'hia_release_bundle.py'
        self.write(helper,(ROOT/'scripts/hia_release_formal.py').read_bytes())
        original=(ROOT/'scripts/hia_release_bundle.py').read_bytes()
        stale=b"raise RuntimeError('CACHED_PROJECT_BYTECODE_EXECUTED')\n#"
        self.write(bundle,stale+b' '*(len(original)-len(stale)))
        os.utime(bundle,(1700000000,1700000000))
        py_compile.compile(str(bundle),doraise=True,invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
        self.write(bundle,original);os.utime(bundle,(1700000000,1700000000))
        loaded=module('fresh_formal_source_fixture',helper)
        self.assertEqual(loaded.release.SCHEMA,release.SCHEMA)
        self.assertEqual(bundle.read_bytes(),original)

    def test_bootstrap_source_replacement_refuses_before_execution_and_closes_fd(self):
        directory=self.root/'bootstrap-fixture';directory.mkdir()
        target=directory/'hia_release_bundle.py';foreign=directory/'foreign.py'
        self.write(target,(ROOT/'scripts/hia_release_bundle.py').read_bytes())
        self.write(foreign,b"raise RuntimeError('FOREIGN_SOURCE_EXECUTED')\n")
        original=os.open;opened=[]
        def replace(path,*args,**kwargs):
            fd=original(path,*args,**kwargs)
            if Path(path)==target:
                opened.append(fd);target.rename(directory/'original.py');target.symlink_to(foreign)
            return fd
        with patch.object(formal.os,'open',replace),self.assertRaisesRegex(ValueError,'source changed'):
            formal._load_release_source(target)
        self.assertEqual(len(opened),1)
        with self.assertRaises(OSError):os.fstat(opened[0])
        self.assertEqual(stat.S_IMODE(foreign.stat().st_mode),0o644)

    def test_workflow_changed_bytes_are_refused_before_parsing(self):
        path=self.core/'.github/workflows/hia-formal.yml';path.write_bytes(path.read_bytes()+b'\n')
        with self.assertRaisesRegex(ValueError,'workflow bytes differ'):formal.load_plan(self.runtime,self.core)

    def test_conditional_altered_platform_and_extra_job_are_rejected(self):
        original=copy.deepcopy(self.workflow)
        mutations=[lambda w:w['jobs']['formal'].update({'runs-on':'self-hosted'}),
                   lambda w:w['jobs']['formal'].update({'timeout-minutes':16}),
                   lambda w:w['jobs']['formal']['steps'][2].update({'if':'always()'}),
                   lambda w:w['jobs']['formal']['steps'][2].update({'shell':'python'}),
                   lambda w:w['jobs'].update({'other':copy.deepcopy(w['jobs']['formal'])})]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.workflow=copy.deepcopy(original);mutate(self.workflow)
                with self.assertRaises(ValueError):self.rebind_fixture()

    def test_only_declared_step_hia_environment_is_added(self):
        step=self.selected['profiles']['formal']['steps'][0]
        inherited={**self.github,**formal.RUNTIME_BUILD_ENV,'PATH':'/usr/bin:/bin'}
        env,added=formal.step_environment(inherited,step,self.core_sha,Path('/tmp/original'),'1')
        self.assertEqual(env['GITHUB_SHA'],self.runtime_sha)
        self.assertEqual(added,{'HIA_EXPECTED_HEAD':self.core_sha})
        self.assertNotIn('HEPTA_HIA_BUILD_CONTRACT_PROFILE',env)
        for key,value in [('PYTHONPATH','/foreign'),('BASH_ENV','/foreign'),('LD_PRELOAD','/foreign'),
                          ('HIA_SKIP_PROOF','1'),('HEPTA_HIA_PENDING_VIEW_PROFILE','native-pending-v2')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                formal.step_environment({**inherited,key:value},step,self.core_sha,Path('/tmp/original'),'1')

    @contextmanager
    def selected_python_fixture(self):
        # Filesystem-only stand-in for setup-python metadata.  This executable is
        # never run, and the fixture is not a proof or hosted-runner qualification.
        cache=self.root/'toolcache';location=cache/'Python'/'3.14.11'/'x64'
        library=location/'lib';library.mkdir(parents=True)
        executable=location/'bin'/'python3.14';self.write(executable,b'not executed\n',0o755)
        alias=executable.with_name('python');alias.symlink_to(executable.name)
        inherited={**self.github,**formal.RUNTIME_BUILD_ENV,'PATH':'/usr/bin:/bin',
                   'RUNNER_TOOL_CACHE':str(cache),'pythonLocation':str(location),
                   'LD_LIBRARY_PATH':str(library)}
        with ExitStack() as stack:
            for name,value in [('platform','linux'),('version_info',(3,14,11,'final',0)),
                               ('prefix',str(location)),('base_prefix',str(location)),
                               ('executable',str(alias))]:
                stack.enter_context(patch.object(formal.sys,name,value))
            stack.enter_context(patch.object(sysconfig,'get_config_var',return_value=str(library)))
            yield inherited,location

    def test_exact_setup_python_library_environment_is_preserved(self):
        step=self.selected['profiles']['formal']['steps'][0]
        with self.selected_python_fixture() as (inherited,location):
            env,added=formal.step_environment(inherited,step,self.core_sha,self.root,'1')
            self.assertEqual(env['LD_LIBRARY_PATH'],str(location/'lib'))
            self.assertEqual(env['pythonLocation'],inherited['pythonLocation'])
            self.assertEqual(env['RUNNER_TOOL_CACHE'],inherited['RUNNER_TOOL_CACHE'])
            self.assertEqual(added,{'HIA_EXPECTED_HEAD':self.core_sha})
            self.assertNotIn('HEPTA_HIA_BUILD_CONTRACT_PROFILE',env)

    def test_setup_python_library_rejects_other_paths_selections_and_loader_overrides(self):
        step=self.selected['profiles']['formal']['steps'][0]
        with self.selected_python_fixture() as (inherited,location):
            mutations=[{'LD_LIBRARY_PATH':str(location/'lib')+':'},
                       {'LD_LIBRARY_PATH':':'+str(location/'lib')},
                       {'LD_LIBRARY_PATH':str(location/'lib')+':/foreign'},
                       {'LD_LIBRARY_PATH':'relative/lib'},
                       {'LD_LIBRARY_PATH':str(location/'lib')+'/'},
                       {'LD_LIBRARY_PATH':str(location/'lib'/'..'/'lib')},
                       {'LD_LIBRARY_PATH':'x'*4097},
                       {'pythonLocation':str(location.parent/'other')},
                       {'pythonLocation':''},{'RUNNER_TOOL_CACHE':''},
                       {'RUNNER_TOOL_CACHE':str(location.parent)},
                       {'LD_PRELOAD':'/foreign'},{'LD_AUDIT':'/foreign'},
                       {'LD_DEBUG':'libs'},{'LD_BIND_NOW':'1'}]
            for delta in mutations:
                with self.subTest(delta=delta),self.assertRaises(ValueError):
                    formal.step_environment({**inherited,**delta},step,self.core_sha,self.root,'1')
            for name,value in [('prefix',str(self.root)),('base_prefix',str(self.root)),
                               ('version_info',(3,14,10,'final',0)),('executable','/usr/bin/true'),
                               ('platform','darwin')]:
                with self.subTest(name=name),patch.object(formal.sys,name,value),self.assertRaises(ValueError):
                    formal.step_environment(inherited,step,self.core_sha,self.root,'1')
            with patch.object(sysconfig,'get_config_var',return_value='/foreign/lib'),self.assertRaises(ValueError):
                formal.step_environment(inherited,step,self.core_sha,self.root,'1')

    def test_setup_python_library_rechecks_actual_path_for_each_step(self):
        step=self.selected['profiles']['formal']['steps'][0]
        with self.selected_python_fixture() as (inherited,location):
            formal.step_environment(inherited,step,self.core_sha,self.root,'1')
            (location/'lib').rename(location/'original-lib')
            (location/'lib').symlink_to('original-lib',target_is_directory=True)
            with self.assertRaisesRegex(ValueError,'library'):
                formal.step_environment(inherited,step,self.core_sha,self.root,'1')

    def test_setup_python_library_rejects_linked_toolcache_and_interpreter(self):
        step=self.selected['profiles']['formal']['steps'][0]
        with self.selected_python_fixture() as (inherited,location):
            cache=Path(inherited['RUNNER_TOOL_CACHE']);alias=self.root/'linked-cache'
            alias.symlink_to(cache,target_is_directory=True)
            selected=alias/'Python'/'3.14.11'/'x64'
            with self.assertRaisesRegex(ValueError,'canonical'):
                formal.step_environment({**inherited,'RUNNER_TOOL_CACHE':str(alias),
                    'pythonLocation':str(selected),'LD_LIBRARY_PATH':str(selected/'lib')},
                    step,self.core_sha,self.root,'1')
            executable=location/'bin'/'python3.14';moved=self.root/'foreign-interpreter'
            executable.rename(moved);executable.symlink_to(moved)
            with self.assertRaisesRegex(ValueError,'interpreter'):
                formal.step_environment(inherited,step,self.core_sha,self.root,'1')

    def test_original_run_and_environment_and_both_streams_required(self):
        directory=self.profile_fixture();self.admit(directory)
        original=(directory/'receipt.json').read_bytes()
        mutations=[lambda r:r['steps'][0].update({'env':{}}),
                   lambda r:r['steps'][0].update({'returncode':None}),
                   lambda r:r['steps'][0].update({'returncode':False}),
                   lambda r:r['steps'][0].update({'returncode':1}),
                   lambda r:r['steps'][0].update({'group_remaining':True}),
                   lambda r:r['steps'][0].update({'leader_reaped':False}),
                   lambda r:r['steps'][0].update({'interrupted':True}),
                   lambda r:r['steps'].pop()]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.write(directory/'receipt.json',original,0o600);self.rewrite(directory,mutate)
                with self.assertRaises(ValueError):self.admit(directory)
        self.write(directory/'receipt.json',original,0o600)
        (directory/'logs/000.stderr').unlink()
        with self.assertRaises(ValueError):self.admit(directory)

    def test_changed_script_and_missing_proof_cannot_be_reattested(self):
        directory=self.profile_fixture()
        self.write(directory/'steps/000.sh',b"printf 'different command\\n'\n")
        self.rewrite(directory,lambda r:r['steps'][0].update({'run':release.pin((directory/'steps/000.sh').read_bytes())}),True)
        with self.assertRaisesRegex(ValueError,'original command'):self.admit(directory)

    def test_rehashed_owner_without_kernel_cleanup_or_complete_reaps_is_refused(self):
        directory=self.profile_fixture();self.admit(directory)
        original_report=(directory/'receipt.json').read_bytes()
        original_owner=(directory/'owners/000.json').read_bytes()
        mutations=[lambda r:r['cleanup'].update(observed_echild=False),
                   lambda r:r['cleanup'].update(elapsed_ns=3000000001),
                   lambda r:r['cleanup'].update(remaining_direct_children=[1002]),
                   lambda r:r['events'].pop(),
                   lambda r:r.update(status='CLEANUP_HOLD'),
                   lambda r:r.update(supervisor_pid=2000),
                   lambda r:r.update(receipt_authorizes_execution=True)]
        for mutate in mutations:
            changed=json.loads(original_owner);mutate(changed);raw=release.canonical(changed)
            self.write(directory/'owners/000.json',raw,0o600)
            self.write(directory/'receipt.json',original_report,0o600)
            self.rewrite(directory,lambda r:r['steps'][0]['owner'].update(receipt_pin=release.pin(raw)),True)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.admit(directory)

    def test_owner_request_cannot_retain_inherited_environment(self):
        directory=self.profile_fixture();request_path=directory/'owners/000.request.json'
        request=json.loads(request_path.read_bytes());request['env']={'INERT_NOT_A_SECRET':'fixture'}
        request_raw=release.canonical(request);self.write(request_path,request_raw,0o600)
        owner_path=directory/'owners/000.json';owner=json.loads(owner_path.read_bytes())
        owner['request_sha256']=release.pin(request_raw)['sha256'];owner_raw=release.canonical(owner)
        self.write(owner_path,owner_raw,0o600)
        self.rewrite(directory,lambda r:r['steps'][0]['owner'].update(
            request_pin=release.pin(request_raw),receipt_pin=release.pin(owner_raw)),True)
        with self.assertRaisesRegex(ValueError,'closed owner request'):self.admit(directory)

    def test_proof_file_removed_or_extra_member_is_rejected(self):
        directory=self.profile_fixture()
        original=(directory/'receipt.json').read_bytes()
        self.write(directory/'unlisted',b'unlisted')
        with self.assertRaisesRegex(ValueError,'file set'):self.admit(directory)
        (directory/'unlisted').unlink()
        self.write(directory/'proof/foreign/report.json',b'{}')
        self.rewrite(directory,lambda r:None,True)
        with self.assertRaisesRegex(ValueError,'outside original'):self.admit(directory)
        (directory/'proof/foreign/report.json').unlink()
        self.write(directory/'receipt.json',original,0o600)
        (directory/'proof/proof-selected-heap-models/report.json').unlink()
        self.rewrite(directory,lambda r:None,True)
        with self.assertRaisesRegex(ValueError,'proof root'):self.admit(directory)

    def test_current_source_and_original_both_snapshots_are_required(self):
        directory=self.profile_fixture()
        changed=copy.deepcopy(self.before);changed['sources']['hepta']['commit']='0'*40
        raw=release.canonical(changed);self.write(directory/'source-after.json',raw)
        self.rewrite(directory,lambda r:r.update({'source_after':release.pin(raw)}),True)
        with self.assertRaisesRegex(ValueError,'before and after source'):self.admit(directory)

    def test_unknown_failed_other_attempt_and_expanded_claims_are_refused(self):
        directory=self.profile_fixture();original=(directory/'receipt.json').read_bytes()
        mutations=[lambda r:r.update({'status':'UNKNOWN'}),lambda r:r.update({'status':'FAILED'}),
                   lambda r:r['workflow'].update({'run_attempt':'2'}),
                   lambda r:r['workflow'].update({'runtime_commit':'f'*40}),
                   lambda r:r.update({'full_language_formally_proved':True}),
                   lambda r:r.update({'receipt_authorizes_execution':True}),
                   lambda r:r.update({'interrupted_signals':[signal.SIGTERM]}),
                   lambda r:r.update({'elapsed_seconds':901}),
                   lambda r:r.update({'elapsed_seconds':True}),
                   lambda r:r.update({'runner_temp':'/tmp/../foreign'}),
                   lambda r:r.update({'retention':{'retained':r['output_roots'],'missing':['absent']}})]
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                self.write(directory/'receipt.json',original,0o600);self.rewrite(directory,mutate)
                with self.assertRaises(ValueError):self.admit(directory)

    def test_transferred_file_modes_never_replace_original_records(self):
        directory=self.profile_fixture()
        for path in directory.rglob('*'):
            if path.is_file():path.chmod(0o644)
        result=self.admit(directory)
        self.assertEqual(result['files']['proof/proof-selected-heap-models/report.json']['mode'],'0600')
        self.write(directory/'proof/proof-selected-heap-models/report.json',b'changed')
        with self.assertRaisesRegex(ValueError,'original bytes'):self.admit(directory)

    def test_six_profiles_from_same_run_are_required(self):
        parent=self.root/'six';parent.mkdir()
        for profile in formal.PROFILES:self.profile_fixture(profile,parent)
        with patch.dict(os.environ,self.github):
            report=formal.admit_all(self.runtime,self.core,self.runtime_sha,parent,self.before)
        self.assertEqual(set(report['profiles']),set(formal.PROFILES))
        self.assertFalse(report['receipt_authorizes_execution'])
        self.assertFalse(report['full_language_formally_proved'])
        first=parent/formal.artifact_name('formal',self.context)
        first.rename(parent/'other-run')
        with patch.dict(os.environ,self.github),self.assertRaisesRegex(ValueError,'all six unique'):
            formal.admit_all(self.runtime,self.core,self.runtime_sha,parent,self.before)

    def test_unchanged_status_flags_do_not_hide_source_mutation(self):
        parent=self.root/'six';parent.mkdir()
        for profile in formal.PROFILES:self.profile_fixture(profile,parent)
        self.git(self.runtime,'update-index','--assume-unchanged','build.rs')
        self.write(self.runtime/'build.rs',b'changed source fixture')
        with patch.dict(os.environ,self.github),self.assertRaisesRegex(ValueError,'actual source'):
            formal.admit_all(self.runtime,self.core,self.runtime_sha,parent,self.before)

    def test_late_proof_mutation_is_detected_before_admission_returns(self):
        directory=self.profile_fixture();original=formal.regular;changed=[]
        target=directory/'proof/proof-selected-heap-models/report.json'
        def read(path,*args):
            raw=original(path,*args)
            if Path(path)==directory/'steps/002.sh' and not changed:
                target.write_bytes(b'late changed proof');changed.append(True)
            return raw
        with patch.object(formal,'regular',read),self.assertRaisesRegex(ValueError,'changed during admission'):
            self.admit(directory)
        self.assertTrue(changed)

    def test_retention_checks_root_kinds_and_never_follows_links(self):
        temp=self.root/'runner-temp';temp.mkdir();output=self.root/'retained';output.mkdir()
        root='original-report';(temp/root).mkdir()
        with self.assertRaisesRegex(ValueError,'empty'):
            formal.retain_outputs(temp,output,[root],True,{root:'directory'})
        (temp/root).rmdir();self.write(temp/'outside',b'original')
        (temp/root).symlink_to(temp/'outside')
        with self.assertRaisesRegex(ValueError,'symlink'):
            formal.retain_outputs(temp,output,[root],True,{root:'file'})
        (temp/root).unlink();self.write(temp/root,b'original')
        with self.assertRaisesRegex(ValueError,'kind'):
            formal.retain_outputs(temp,output,[root],True,{root:'directory'})

    def step_output(self):
        output=self.root/'actual-inert-step';output.mkdir();(output/'steps').mkdir();(output/'logs').mkdir()
        return output

    def test_actual_inert_step_uses_original_bash_and_keeps_both_streams(self):
        output=self.step_output()
        libc=ctypes.CDLL(None,use_errno=True);before=ctypes.c_int();after=ctypes.c_int()
        self.assertEqual(libc.prctl(37,ctypes.byref(before),0,0,0),0)
        step={'index':0,'name':'inert actual shell','run':"printf '%s' \"$ORIGINAL\"; printf 'err' >&2\n",
              'env':{'ORIGINAL':'source-bound inert fixture'}}
        env,added=formal.step_environment({'PATH':'/usr/bin:/bin'},step,self.core_sha,self.root,'1')
        row=formal.execute_step(step,self.core,output,env,self.core_sha,self.root,'1',time.monotonic()+5)
        self.assertEqual(libc.prctl(37,ctypes.byref(after),0,0,0),0)
        self.assertEqual(after.value,before.value,'release caller must not become a subreaper')
        self.assertEqual(row['returncode'],0);self.assertTrue(row['leader_reaped'])
        self.assertFalse(row['group_remaining']);self.assertFalse(row['interrupted'])
        self.assertEqual((output/'logs/000.stdout').read_bytes(),b'source-bound inert fixture')
        self.assertEqual((output/'logs/000.stderr').read_bytes(),b'err')
        self.assertEqual((output/'steps/000.sh').read_bytes(),step['run'].encode())

    def test_actual_nonzero_and_deadline_never_become_success(self):
        for suffix,body,limit,expected in [('error',"printf 'kept'; exit 7\n",5,7),
                                          ('timeout',"sleep 30\n",0.5,None)]:
            with self.subTest(suffix=suffix):
                output=self.root/suffix;output.mkdir();(output/'steps').mkdir();(output/'logs').mkdir()
                step={'index':0,'name':suffix,'run':body,'env':{}}
                row=formal.execute_step(step,self.core,output,{'PATH':'/usr/bin:/bin'},self.core_sha,self.root,'1',time.monotonic()+limit)
                self.assertTrue(row['leader_reaped'])
                self.assertTrue(row['observed_echild']);self.assertFalse(row['group_remaining'])
                owner=json.loads((output/row['owner']['receipt']).read_bytes())
                self.assertTrue(owner['cleanup']['complete'])
                self.assertLess(owner['cleanup']['elapsed_ns'],3000000000)
                if expected is not None:
                    self.assertEqual(row['returncode'],expected)
                    self.assertEqual((output/'logs/000.stdout').read_bytes(),b'kept')
                else:
                    self.assertTrue(row['interrupted']);self.assertIsNotNone(row['error'])
                    self.assertNotEqual(row['returncode'],0)

    def actual_background_descendant(self,new_session):
        # Only this test process temporarily owns baseline leaks for cleanup.
        # Production execute_step must never change its caller's subreaper flag.
        libc=ctypes.CDLL(None,use_errno=True);previous=ctypes.c_int()
        self.assertEqual(libc.prctl(37,ctypes.byref(previous),0,0,0),0)
        self.assertEqual(libc.prctl(36,1,0,0,0),0)
        pid_path=self.root/'background.pid';pid=None
        try:
            program=('import os,time; from pathlib import Path; '+
                ('os.setsid(); ' if new_session else '')+
                'Path('+repr(str(pid_path))+').write_text(str(os.getpid())); time.sleep(30)')
            body=(shlex.quote(formal.sys.executable)+' -I -B -c '+shlex.quote(program)+' &\n'+
                  'while [ ! -s '+shlex.quote(str(pid_path))+' ]; do sleep 0.01; done\n')
            output=self.step_output();step={'index':0,'name':'inert detached child','run':body,'env':{}}
            row=formal.execute_step(step,self.core,output,{'PATH':'/usr/bin:/bin'},self.core_sha,self.root,'1',time.monotonic()+5)
            pid=int(pid_path.read_text());actual=ctypes.c_int()
            self.assertEqual(libc.prctl(37,ctypes.byref(actual),0,0,0),0);self.assertEqual(actual.value,1)
            self.assertFalse(row['group_remaining']);self.assertTrue(row.get('observed_echild',False))
            self.assertEqual(row['returncode'],0);self.assertIsNone(row['error'])
            owner=json.loads((output/row['owner']['receipt']).read_bytes())
            children={item['pid']:item for item in owner['direct_and_adopted_children']}
            self.assertIn(pid,children)
            if new_session:self.assertEqual(children[pid]['sid'],pid)
            self.assertTrue(owner['cleanup']['complete']);self.assertTrue(owner['cleanup']['observed_echild'])
            self.assertLess(owner['cleanup']['elapsed_ns'],3000000000)
            self.assertEqual(owner['cleanup']['remaining_direct_children'],[])
            self.assertFalse(Path('/proc/%d'%pid).exists())
        finally:
            try:
                if pid is None and pid_path.exists():pid=int(pid_path.read_text())
                if pid is not None:
                    try:
                        observed=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                        # A direct unreaped child cannot have its PID reused here.
                        if observed is None:os.kill(pid,signal.SIGKILL)
                        deadline=time.monotonic()+3
                        while observed is None and time.monotonic()<deadline:
                            time.sleep(0.01);observed=os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                        self.assertIsNotNone(observed,'reference cleanup remained unknown')
                        self.assertEqual(os.waitpid(pid,os.WNOHANG)[0],pid)
                    except ChildProcessError:pass
            finally:
                self.assertEqual(libc.prctl(36,previous.value,0,0,0),0)

    def test_actual_background_child_is_reaped_before_step_completion(self):
        self.actual_background_descendant(False)

    def test_actual_setsid_descendant_is_reaped_before_step_completion(self):
        self.actual_background_descendant(True)

    def test_second_stream_open_failure_closes_original_first_descriptor(self):
        output=self.step_output();original=os.open;opened=[]
        def open_file(path,*args,**kwargs):
            if Path(path)==output/'logs/000.stderr':raise OSError('inert second open failure')
            fd=original(path,*args,**kwargs)
            if Path(path)==output/'logs/000.stdout':opened.append(fd)
            return fd
        step={'index':0,'name':'inert no-spawn','run':'true\n','env':{}}
        with patch.object(formal.os,'open',open_file),patch.object(formal.subprocess,'Popen') as start:
            row=formal.execute_step(step,self.core,output,{'PATH':'/usr/bin:/bin'},self.core_sha,self.root,'1',time.monotonic()+5)
        start.assert_not_called();self.assertIsNone(row['returncode']);self.assertIn('second open',row['error'])
        self.assertEqual(len(opened),1)
        with self.assertRaises(OSError):os.fstat(opened[0])

    def test_failed_profile_keeps_partial_evidence_and_does_not_run_next_step(self):
        profile='selected-heap-models'
        self.workflow['jobs'][profile]['steps'][2]['run']="printf 'original failure'; exit 7\n"
        self.workflow['jobs'][profile]['steps'][3]['run']='touch "$RUNNER_TEMP/should-not-run"\n'
        self.rebind_fixture()
        temp=self.root/'runner';temp.mkdir();parent=temp/'evidence';parent.mkdir();output=parent/profile
        env={**self.github,**formal.RUNTIME_BUILD_ENV,'PATH':'/usr/bin:/bin','RUNNER_TEMP':str(temp)}
        with patch.dict(os.environ,env,clear=True),patch.object(formal.sys,'version_info',(3,14,0,'final',0)):
            with self.assertRaisesRegex(ValueError,'did not complete'):
                formal.run_profile(self.runtime,self.core,self.runtime_sha,profile,output)
        report=json.loads((output/'receipt.json').read_bytes())
        self.assertEqual(report['status'],'FAILED');self.assertEqual(len(report['steps']),1)
        self.assertFalse((temp/'should-not-run').exists())
        self.assertEqual((output/'logs/000.stdout').read_bytes(),b'original failure')
        self.assertFalse(report['receipt_authorizes_execution'])
        with self.assertRaises(ValueError):self.admit(output,profile)

    def test_inert_profile_records_original_complete_sources_and_outputs(self):
        profile='selected-heap-models'
        self.workflow['jobs'][profile]['steps'][-2]['run']=(
            'mkdir "$RUNNER_TEMP/proof-selected-heap-models" "$RUNNER_TEMP/checker-selected-heap-models"\n'
            'printf \'{"test_fixture":true,"full_language_formally_proved":false}\\n\' '
            '> "$RUNNER_TEMP/proof-selected-heap-models/report.json"\n'
            'printf \'{"test_fixture":true}\\n\' > "$RUNNER_TEMP/checker-selected-heap-models/installation.json"\n')
        self.rebind_fixture()
        temp=self.root/'runner';temp.mkdir();parent=temp/'evidence';parent.mkdir();output=parent/profile
        env={**self.github,**formal.RUNTIME_BUILD_ENV,'PATH':'/usr/bin:/bin','RUNNER_TEMP':str(temp)}
        with patch.dict(os.environ,env,clear=True),patch.object(formal.sys,'version_info',(3,14,0,'final',0)):
            report=formal.run_profile(self.runtime,self.core,self.runtime_sha,profile,output)
        self.assertEqual(report['status'],'PASS');self.assertEqual(len(report['steps']),3)
        self.assertEqual(report['source_before'],report['source_after'])
        self.assertFalse(report['receipt_authorizes_execution'])
        self.assertFalse(report['full_language_formally_proved'])
        self.admit(output,profile)

    def test_final_receipt_serialization_respects_original_profile_deadline(self):
        profile='selected-heap-models'
        self.workflow['jobs'][profile]['steps'][-2]['run']=(
            'mkdir "$RUNNER_TEMP/proof-selected-heap-models" "$RUNNER_TEMP/checker-selected-heap-models"\n'
            'printf \'{"test_fixture":true,"full_language_formally_proved":false}\\n\' '
            '> "$RUNNER_TEMP/proof-selected-heap-models/report.json"\n'
            'printf \'{"test_fixture":true}\\n\' > "$RUNNER_TEMP/checker-selected-heap-models/installation.json"\n')
        self.rebind_fixture()
        original_clock=formal.time.monotonic
        original_replace=formal._replace_receipt
        seconds=self.selected['profiles'][profile]['timeout_minutes']*60
        for boundary,offset in (('before',-0.001),('exact',0.0),('after',0.001)):
            with self.subTest(boundary=boundary):
                temp=self.root/('runner-seal-'+boundary);temp.mkdir()
                parent=temp/'evidence';parent.mkdir();output=parent/profile
                env={**self.github,**formal.RUNTIME_BUILD_ENV,'PATH':'/usr/bin:/bin','RUNNER_TEMP':str(temp)}
                clock={'started':None,'sealed':None};published=[]

                def now():
                    observed=original_clock() if clock['sealed'] is None else clock['sealed']
                    if clock['started'] is None:clock['started']=observed
                    return observed

                def retain_receipt(directory,value):
                    original_replace(directory,value)
                    if value['status']=='PASS':
                        # Advance only after the original canonical bytes have
                        # actually been written and atomically made visible.
                        published.append((directory/'receipt.json').read_bytes())
                        clock['sealed']=clock['started']+seconds+offset

                with patch.dict(os.environ,env,clear=True), \
                     patch.object(formal.sys,'version_info',(3,14,0,'final',0)), \
                     patch.object(formal.time,'monotonic',side_effect=now), \
                     patch.object(formal,'_replace_receipt',side_effect=retain_receipt):
                    if offset>0:
                        with self.assertRaisesRegex(ValueError,'final receipt publication'):
                            formal.run_profile(self.runtime,self.core,self.runtime_sha,profile,output)
                    else:
                        result=formal.run_profile(self.runtime,self.core,self.runtime_sha,profile,output)
                        self.assertEqual(result['status'],'PASS')
                self.assertEqual(len(published),1)
                original=json.loads(published[0])
                self.assertEqual(original['status'],'PASS')
                self.assertEqual(original['source_before'],original['source_after'])
                self.assertEqual(len(original['steps']),3)
                self.assertTrue(all(row['returncode']==0 and row['leader_reaped']
                    and row['observed_echild'] and row['group_remaining'] is False
                    for row in original['steps']))
                self.assertEqual(clock['sealed'],clock['started']+seconds+offset)
                retained=json.loads((output/'receipt.json').read_bytes())
                self.assertFalse(retained['receipt_authorizes_execution'])
                self.assertFalse(retained['full_language_formally_proved'])
                if offset>0:
                    self.assertEqual(retained['status'],'FAILED')
                    self.assertIn('final receipt publication',retained['error'])
                    self.assertGreater(retained['elapsed_seconds'],seconds)
                    self.assertEqual(retained['steps'],original['steps'])
                    self.assertEqual(retained['files'],original['files'])
                    with self.assertRaises(ValueError):self.admit(output,profile)
                else:
                    self.assertEqual(retained,result)
                    self.admit(output,profile)

    def test_six_job_workflow_cannot_package_before_original_formal_completion(self):
        value=formal.parse_workflow((ROOT/'.github/workflows/release.yml').read_bytes())
        jobs=value['jobs'];matrix=jobs['formal-replay']
        self.assertFalse(matrix['strategy']['fail-fast'])
        self.assertEqual({r['profile']:r['timeout_minutes'] for r in matrix['strategy']['matrix']['include']},
                         {k:v[1] for k,v in formal.PROFILES.items()})
        self.assertEqual(matrix['timeout-minutes'],'${{ matrix.timeout_minutes }}')
        self.assertEqual(set(jobs['qualify-and-package']['needs']),{'verify-release','formal-replay'})
        run='\n'.join(s.get('run','') for s in jobs['qualify-and-package']['steps'])
        self.assertIn('--formal-dir "$RUNNER_TEMP/release-formal-evidence"',run)
        downloads=[s for s in jobs['qualify-and-package']['steps'] if s.get('with',{}).get('pattern','').startswith('hia-release-formal-')]
        self.assertEqual(len(downloads),1);self.assertFalse(downloads[0]['with']['merge-multiple'])
        self.assertIn('${{ github.run_id }}-${{ github.run_attempt }}',downloads[0]['with']['pattern'])


class RepositoryFormalPairControls(unittest.TestCase):
    def test_repository_formal_selection_matches_the_active_release_pair(self):
        selected, _ = release.contract(ROOT)
        current = release.decode(release.regular(ROOT / "config/hia-source-pair.json", 65536))
        declared = release.decode(release.regular(ROOT / formal.CONTRACT, 65536))
        self.assertEqual(declared["core_commit"], selected["core"]["commit"])
        self.assertEqual(declared["core_commit"], current["hepta_source_sha"])



if __name__=='__main__':
    unittest.main()


