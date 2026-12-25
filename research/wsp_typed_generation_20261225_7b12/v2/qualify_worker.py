# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite real Dispatcher routing tests with explicit non-model fixtures.

No Session.open/model loader is invoked. Fixture provider admission is not an
installed-worker or ROCm claim. Durable pending/done logic is the candidate's
actual Dispatcher; faults target its post-execution persistence boundary.
"""
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import sys
from types import SimpleNamespace
from unittest.mock import patch

from weight_runtime.errors import WeightError, canonical, digest
from weight_runtime.generation import (GenerationBinding, GenerationPending,
    GenerationRejected, parse_params)
from weight_runtime.transport import Dispatcher
import weight_runtime.transport as transport
from journal_admission import NativeAdmission, retained_control, check_admission

IDENTITY = {'domain':'pocket_six_f32_v1', 'owner_sha256':'1'*64,
    'implementation_sha256':'2'*64, 'load_profile_sha256':'3'*64,
    'quality_authority_sha256':'4'*64, 'native_reducer_sha256':'5'*64,
    'production_authority':False}


class FixtureProvider:
    def __init__(self):
        self.model_id, self.backend_id, self.module = 'fixture-model', 'fixture-backend', object()
        self.closed = False
        self.close_calls = 0
        self.fail_close = False

    def close(self):
        self.close_calls += 1
        if self.fail_close:
            raise OSError('fixture provider cleanup unreturned')
        self.closed = True


class FixtureExecutor:
    def __init__(self):
        self.calls = 0
        self.mode = 'return'
        self.binding = None
        self.session = None
        self.detach_attempts = 0
        self.closing_observations = 0

    def check_session(self, session):
        if self.session is not None and session is not self.session:
            raise WeightError('FIXTURE_IDENTITY', 'Fixture session differs')
        self.session = session

    def execute(self, command, **original):
        self.calls += 1
        if command['kind'] not in ('inspect', 'observe'):
            if self.mode == 'unknown':
                raise GenerationPending('fixture_effect_without_completion')
            if self.mode == 'generic':
                raise OSError('fixture failure after effect')
            if self.mode == 'refused':
                raise GenerationRejected('fixture_completed_refusal')
            if self.mode == 'mutate_identity':
                self.binding.identity['load_profile_sha256'] = '9' * 64
            if self.mode == 'oversized':
                return {'execution_permit':False, 'production_authority':False, 'large':'x'*(129*1024)}
        return {'fixture_only': True, 'original_request_sha256': original['request_sha256'],
                'accepted': False, 'execution_permit':False, 'production_authority':False}

    def detach(self, session):
        if session is not self.session:
            raise GenerationPending('fixture_wrong_detach')
        self.detach_attempts += 1
        if self.mode == 'pending_detach':
            raise GenerationPending('fixture_original_cleanup_unresolved')
        return {'closed':True,'execution_permit':False,'production_authority':False}

    def observe_closed(self, command, *, session, **original):
        if session is not self.session or command['kind'] not in ('inspect','observe'):
            raise GenerationPending('fixture_invalid_closing_observation')
        self.closing_observations += 1
        return {'historical_observation_only':True,'closing':True,'cleanup_confirmed':False,
                'execution_permit':False,'production_authority':False}


def run(output, evidence):
    output = Path(output)
    output.mkdir(mode=0o700, exist_ok=False)
    records, calls = [], []
    def check(name, value, details=None):
        if value is not True:
            raise AssertionError(name)
        records.append(name)
        evidence.check('worker_' + name, True, details)

    def fixture(name, bound=True):
        d = Dispatcher('fixture-' + name)
        directory = output / name
        directory.mkdir(mode=0o700)
        # Only fixture admission is substituted. The unchanged original path
        # policy, ledger recovery, routing and atomic pending/done code run.
        d._prepare_ledger({'op':'open', 'params':{'input_roots':[str(directory)],
                                               'output_root':str(directory / 'artifacts')}})
        d.session.provider = FixtureProvider()
        x = FixtureExecutor()
        if bound:
            b = GenerationBinding(session_id=d.session.session_id,
                model_id=d.session.provider.model_id, backend_id=d.session.provider.backend_id,
                identity=IDENTITY, executor=x)
            x.binding = b
            d.session.bind_generation(b)
        else:
            b = SimpleNamespace(binding_sha256='0'*64)
        calls.append(x)
        return d, x, b

    def request(d, b, key, kind='prepare'):
        command = {'kind':kind}
        if kind == 'observe':
            command['transaction_id'] = 'fixture-transaction'
        elif kind not in ('inspect',):
            command.update(transaction_id='fixture-transaction',
                expected={'head_sha256':'6'*64, 'control_word':'0'})
        return {'id':key, 'session_id':d.session.session_id, 'op':'generation',
            'params':{'domain':'pocket_six_f32_v1', 'binding_sha256':b.binding_sha256,
                      'command':command}}

    def files(d, r):
        key = digest(r['id'])
        return d.ledger / (key + '.pending.json'), d.ledger / (key + '.done.json')

    d, x, b = fixture('unbound', False)
    r = request(d,b,'unbound','inspect'); answer = d.handle(r)
    check('default_unbound', answer['error']['code']=='GENERATION_UNBOUND' and x.calls==0
          and files(d,r)[1].is_file())
    d, x, b = fixture('completed')
    r = request(d,b,'first'); answer = d.handle(r)
    check('completed_original_request', answer['ok'] and x.calls==1 and files(d,r)[1].is_file())
    check('completed_exact_replay_zero_calls', d.handle(deepcopy(r))==answer and x.calls==1)
    changed=deepcopy(r);changed['params']['command']['transaction_id']='other'
    check('changed_request_conflicts', d.handle(changed)['error']['code']=='IDEMPOTENCY_CONFLICT' and x.calls==1)
    probe={'id':'probe','session_id':d.session.session_id,'op':'probe','params':{}}
    check('exclusive_generation_blocks_old_probe', d.handle(probe)['error']['code']=='GENERATION_SESSION_EXCLUSIVE')
    try:
        d.session.bind_generation(b)
    except WeightError:
        check('binding_attaches_once', True)
    else:
        raise AssertionError('binding reused')
    mutations = [('top_authority',lambda p:p.update(authority=True)),
        ('quality_flag',lambda p:p['command'].update(accepted=True)),
        ('native_facts',lambda p:p['command'].update(facts=1823)),
        ('worker_path',lambda p:p.update(path='/not-an-input')),
        ('noncanonical_word',lambda p:p['command']['expected'].update(control_word='00')),
        ('invalid_phase',lambda p:p['command']['expected'].update(control_word='6')),
        ('high_word',lambda p:p['command']['expected'].update(control_word=str(1<<60))),
        ('numeric_word',lambda p:p['command']['expected'].update(control_word=0)),
        ('long_transaction',lambda p:p['command'].update(transaction_id='a'*97)),
        ('wrong_domain',lambda p:p.update(domain='another_domain')),
        ('low_timeout',lambda p:p.update(timeout_ms=999)),
        ('boolean_timeout',lambda p:p.update(timeout_ms=True))]
    for name, mutate in mutations:
        r=request(d,b,name);mutate(r['params']);before=x.calls
        value=d.handle(r)
        check('reject_'+name, value['ok'] is False and x.calls==before and files(d,r)[1].is_file())
    for mode in ('unknown','generic','mutate_identity','oversized'):
        d,x,b=fixture(mode);x.mode=mode;r=request(d,b,'effect')
        value=d.handle(r);p,q=files(d,r)
        check(mode+'_preserves_original_pending', value['error']['code']=='UNKNOWN_OPERATION_STATE'
              and p.is_file() and not q.exists() and len(d.unknown_pending)==1 and x.calls==1)
        value=d.handle(r)
        check(mode+'_same_key_not_reissued', value['error']['code']=='UNKNOWN_OPERATION_STATE' and x.calls==1)
        next_request=request(d,b,'next')
        check(mode+'_later_computation_held',
              d.handle(next_request)['error']['code']=='UNKNOWN_OPERATION_STATE' and x.calls==1
              and not files(d,next_request)[0].exists())
        if mode != 'mutate_identity':
            check(mode+'_readonly_observation_available', d.handle(request(d,b,'observe','observe'))['ok']
                  and x.calls==2)
    d,x,b=fixture('done_failure');r=request(d,b,'effect')
    original=transport.atomic_create
    def fail_done(path,data):
        if Path(path).name.endswith('.done.json'):
            raise OSError('injected metadata persistence failure')
        return original(path,data)
    with patch.object(transport,'atomic_create',fail_done):
        answer=d.handle(r)
    check('completion_persistence_unknown_in_live_process', answer['error']['code']=='UNKNOWN_OPERATION_STATE'
          and x.calls==1 and not files(d,r)[1].exists() and len(d.unknown_pending)==1)
    check('persistence_failure_blocks_next_effect',
          d.handle(request(d,b,'next'))['error']['code']=='UNKNOWN_OPERATION_STATE' and x.calls==1)
    restarted=Dispatcher(d.session.session_id)
    restarted._prepare_ledger({'op':'open','params':{'input_roots':[str(output)],
                               'output_root':str(d.ledger.parent)}})
    check('cold_pending_recovery_no_model', len(restarted.unknown_pending)==1
          and restarted.session.provider is None)
    d,x,b=fixture('response_failure');r=request(d,b,'effect')
    with patch.object(transport,'response_bytes',side_effect=WeightError('SIZE','injected response failure')):
        answer=d.handle(r)
    check('post_effect_response_error_is_unknown', answer['error']['code']=='UNKNOWN_OPERATION_STATE'
          and not files(d,r)[1].exists() and x.calls==1)
    d,x,b=fixture('known_refusal');x.mode='refused';r=request(d,b,'effect')
    answer=d.handle(r)
    check('known_refusal_is_completed_without_zero_work_claim',
          answer['error']['code']=='GENERATION_REJECTED'
          and answer['error']['details']['zero_work_claimed'] is False and files(d,r)[1].is_file())
    check('known_refusal_exact_replay',d.handle(r)==answer and x.calls==1)
    close={'id':'close','op':'close','session_id':d.session.session_id,'params':{}}
    answer=d.handle(close)
    check('original_close_detaches_binding',answer['ok'] and d.session.closed and b._detached)
    check('closed_original_replay_is_historical',d.handle(close)==answer)
    d,x,b=fixture('pending_close');x.mode='pending_detach'
    close={'id':'close','op':'close','session_id':d.session.session_id,'params':{}}
    answer=d.handle(close)
    check('unresolved_close_preserves_original_binding',
          answer['error']['code']=='UNKNOWN_OPERATION_STATE' and d.session.closed
          and d.session._generation_binding is b and b._closing and not b._detached
          and b._session is d.session and x.detach_attempts==1 and not files(d,close)[1].exists())
    check('closing_transport_remains_observable',d.session.generation_closing() is True)
    check('same_pending_close_does_not_retry_cleanup',
          d.handle(close)['error']['code']=='UNKNOWN_OPERATION_STATE' and x.detach_attempts==1)
    observation=d.handle(request(d,b,'closing-inspect','inspect'))
    check('closed_session_observes_only_original_closing_owner',
          observation['ok'] and observation['result']['result']['historical_observation_only'] is True
          and observation['result']['result']['cleanup_confirmed'] is False
          and x.calls==0 and x.closing_observations==1 and x.detach_attempts==1)
    check('closing_new_command_has_no_authority',
          d.handle(request(d,b,'closing-prepare'))['error']['code']=='UNKNOWN_OPERATION_STATE' and x.calls==0)
    close2={**close,'id':'explicit-original-cleanup-observation'}
    answer=d.handle(close2)
    check('new_close_keeps_original_unresolved_owner',
          answer['error']['code']=='UNKNOWN_OPERATION_STATE' and x.detach_attempts==2
          and d.session._generation_binding is b and not b._detached and not files(d,close2)[1].exists())
    wrong=request(d,b,'wrong-closing-binding','inspect')
    wrong['params']['binding_sha256']='f'*64
    check('closing_wrong_binding_has_no_observation',
          not d.handle(wrong)['ok'] and x.closing_observations==1 and x.calls==0)
    # This explicit fixture transition models the original owner eventually
    # returning confirmed cleanup; it is not a model publication or recovery.
    x.mode='return';provider=d.session.provider
    close3={**close,'id':'explicit-original-cleanup-confirmed'}
    answer=d.handle(close3)
    check('confirmed_original_cleanup_finishes_detach',
          answer['ok'] and b._detached and not b._closing
          and d.session._generation_binding is None and d.session.provider is None
          and provider.close_calls==1 and x.detach_attempts==3
          and d.session.generation_closing() is False)
    d,x,b=fixture('provider_close_unknown');provider=d.session.provider;provider.fail_close=True
    close={'id':'close','op':'close','session_id':d.session.session_id,'params':{}}
    answer=d.handle(close)
    check('provider_cleanup_exception_retains_native_close_and_binding',
          answer['error']['code']=='UNKNOWN_OPERATION_STATE' and d.session.generation_closing()
          and d.session._generation_binding is b and not b._detached
          and b._owner_close_receipt is not None and x.detach_attempts==1
          and provider.close_calls==1 and not files(d,close)[1].exists())
    observe=d.handle(request(d,b,'observe-provider-close','inspect'))
    check('provider_cleanup_unknown_remains_observable',
          observe['ok'] and x.closing_observations==1 and x.calls==0)
    answer=d.handle({**close,'id':'later-explicit-cleanup'})
    check('unreturned_provider_cleanup_is_not_implicitly_reissued',
          answer['error']['code']=='UNKNOWN_OPERATION_STATE' and provider.close_calls==1
          and x.detach_attempts==1 and d.session._generation_binding is b)
    d,x,b=fixture('close_receipt_failure')
    close={'id':'close','op':'close','session_id':d.session.session_id,'params':{}}
    with patch.object(transport,'atomic_create',fail_done):
        answer=d.handle(close)
    check('confirmed_close_receipt_persistence_failure_remains_unknown',
          answer['error']['code']=='UNKNOWN_OPERATION_STATE'
          and not files(d,close)[1].exists() and len(d.unknown_pending)==1
          and b._detached and d.session.provider is None and x.detach_attempts==1)
    check('same_failed_close_receipt_never_reexecutes',
          d.handle(close)['error']['code']=='UNKNOWN_OPERATION_STATE' and x.detach_attempts==1)
    check('no_torch_or_native_import', 'torch' not in sys.modules
          and 'hepta.hia_agent_service' not in sys.modules)
    return {'passed':True,'checks':records,'fixture_executor_entries':sum(x.calls for x in calls),
            'new_model_forward_calls':0,'new_Torch_imports':0,'new_native_calls':0,
            'Session_open_qualified':False,'installed_worker_qualified':False}


def cas_fixtures(output,evidence):
    path=Path(output)/'cas.sqlite3'
    db=sqlite3.connect(path,isolation_level=None);db.row_factory=sqlite3.Row
    db.executescript('CREATE TABLE wsp_pocket_six_f32_owners(owner TEXT,binding BLOB,head BLOB,next_generation INTEGER,next_epoch INTEGER);'
                     'CREATE TABLE wsp_pocket_six_f32_versions(owner TEXT,generation INTEGER,body BLOB);')
    binding={'fixture':'control-metadata-only'}
    head={'owner':'fixture','generation':0,'epoch':0,'fenced':False,'pending':None}
    db.execute('INSERT INTO wsp_pocket_six_f32_owners VALUES(?,?,?,?,?)',
               ('fixture',canonical(binding),canonical(head),1,1))
    db.execute('INSERT INTO wsp_pocket_six_f32_versions VALUES(?,?,?)',
               ('fixture',0,canonical({'generation':0,'record':'immutable-parent'})))
    journal=SimpleNamespace(owner='fixture',binding=binding,store=SimpleNamespace(db=db),
        _decode=lambda raw:json.loads(raw),
        _head=lambda:json.loads(db.execute('SELECT head FROM wsp_pocket_six_f32_owners').fetchone()[0]),
        _operation=lambda key:None)
    before=retained_control(journal)
    admit=NativeAdmission('fixture','prepare','1'*64,before['expected']['head_sha256'],
                          before['word'],1+(1<<4)+(1<<32),'2'*64)
    def refused(label,action):
        try:action()
        except ValueError:evidence.check('cas_'+label,True)
        else:raise AssertionError(label)
    refused('requires_original_transaction',lambda:check_admission(journal,admit,'prepare'))
    db.execute('BEGIN IMMEDIATE')
    check_admission(journal,admit,'prepare')
    db.execute('ROLLBACK')
    evidence.check('cas_matching_complete_descriptor',True)
    other=sqlite3.connect(path,isolation_level=None)
    other.execute('UPDATE wsp_pocket_six_f32_owners SET next_generation=2')
    db.execute('BEGIN IMMEDIATE')
    refused('unchanged_head_changed_reservation_is_stale',lambda:check_admission(journal,admit,'prepare'))
    db.execute('ROLLBACK')
    other.execute('UPDATE wsp_pocket_six_f32_owners SET next_generation=1')
    other.execute('UPDATE wsp_pocket_six_f32_versions SET body=?',(canonical({'generation':0,'record':'different'}),))
    db.execute('BEGIN IMMEDIATE')
    refused('changed_published_metadata_is_stale',lambda:check_admission(journal,admit,'prepare'))
    db.execute('ROLLBACK')
    other.execute('UPDATE wsp_pocket_six_f32_owners SET next_epoch=?',((1<<28)+1,))
    refused('no_counter_truncation',lambda:retained_control(journal))
    other.close();db.close()
    return {'checks':5,'passed':True,'fixture_SQLite_only':True,'model_or_native_calls':0,
            'actual_SixTensorJournal_effects_qualified':False}
