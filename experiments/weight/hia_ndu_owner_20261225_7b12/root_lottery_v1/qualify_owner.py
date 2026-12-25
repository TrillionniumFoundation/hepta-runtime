# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One frozen real-artifact transaction matrix; no optimizer or new worlds."""
import json
import multiprocessing
import os
from pathlib import Path
import resource
import shutil
import sys
import time
import traceback
from bundle_contract import Bundle, WORLD_SHA, SCOPE, pin
from selector_contract import parameter
from native_bridge import NativeBridge
from quality import QualityAuthority
from lottery_owner import RootLotteryOwner, Refusal
HERE=Path(__file__).resolve().parent
RUNTIME=HERE.parent
sys.path.insert(0,str(RUNTIME/'factored_batch_recovery_v1'))
from durable import DurableWriter


class Injected(RuntimeError):
    pass


def main():
    protocol=json.loads((HERE/'OWNER_PROTOCOL.json').read_bytes())
    for rel,expected in protocol['implementation']['files'].items():
        assert pin((RUNTIME/rel).read_bytes())==expected,rel
    for value in protocol['qualifications'].values():
        assert pin(Path(value['path']).read_bytes())==value['pin']
    identity=json.loads((RUNTIME/'COMPILER_62649_OWNER_IDENTITY.json').read_bytes())
    for rel,expected in identity['files'].items():
        assert pin((RUNTIME/'compiler_62649'/rel).read_bytes())=={k:expected[k]for k in('bytes','sha256')}
    out=Path(protocol['run_root']);out.mkdir(parents=True,exist_ok=False)
    scratch=out/'tmp';scratch.mkdir(mode=0o700);os.environ['TMPDIR']=str(scratch)
    writer=DurableWriter(out);save=writer.save
    save(out/'START.json',{'protocol':pin((HERE/'OWNER_PROTOCOL.json').read_bytes()),
        'planned_native_call_bound':[0,17],'original_model_DP_gradients_worlds':0,
        'root_OS_entropy_draw_bound':[0,3],'administrative_UUID_draw_bound':[0,2]})
    native=NativeBridge(RUNTIME,protocol['qualifications'],out/'native',save)
    bundle=Bundle(HERE/'bundle',protocol['bundle_manifest_sha256'])
    authority=QualityAuthority(bundle,native)
    owners=[];checks=[];phase='setup'
    result={'completed':False,'scope':SCOPE,'production_adoption':False,'fresh_confirmation':False,
        'native_calls_range':[0,17],'root_OS_entropy_draw_range':[0,3],
        'new_original_model_DP_gradients_worlds':0,'pure_native_cpu_ns':None}
    start,wall=time.process_time_ns(),time.monotonic_ns();before=resource.getrusage(resource.RUSAGE_CHILDREN)

    def record(name,value):
        checks.append({'name':name,**value});save(out/('%02d_%s.json'%(len(checks),name)),checks[-1])

    def expect_refusal(name,fn):
        count=native.sequence
        try:fn()
        except (Refusal,ValueError)as error:
            assert native.sequence==count
            record(name,{'passed':True,'error_type':type(error).__name__,'new_native_calls':0})
            return
        raise AssertionError('expected refusal: '+name)

    def open_owner(path,bundle=bundle,authority=authority,create=False,fault=None):
        x=RootLotteryOwner(path,bundle,authority,native,protocol['implementation'],save,create=create,fault=fault)
        owners.append(x);return x

    try:
        owner=open_owner(out/'main-owner',create=True)
        phase='initialize_safe_parent'
        init=owner.edit('initialize-safe',{'generation':0,'epoch':0},parameter(0),initialize=True)
        assert init['status']=='accepted'and owner.current()['k']==0
        record('actual_safe_parent',{'passed':True,'receipt':init})
        current=owner.current()['current'];candidate=bundle.data['MIX_Q48.f64le']
        def lose_reply(stage):
            if stage=='after_commit':raise Injected('qualification: committed reply is lost')
        owner.fault=lose_reply;phase='real_candidate_publication_lost_reply'
        try:owner.edit('accept-primary',current,candidate)
        except Injected:pass
        else:raise AssertionError('lost-reply injection missing')
        count=native.sequence;owner.close();owners.remove(owner);owner=open_owner(out/'main-owner')
        accepted=owner.edit('accept-primary',current,candidate)
        assert accepted['status']=='accepted'and accepted['replay']and native.sequence==count
        active=owner.current();assert active['k']==bundle.k
        record('actual_primary_cold_replay',{'passed':True,'receipt':accepted,'current':active,
            'new_native_on_replay':0,'root_draws_on_replay':0})
        expect_refusal('same_key_different_parameter',lambda:owner.edit('accept-primary',current,parameter(bundle.k+1)))
        expect_refusal('stale_head',lambda:owner.edit('stale-head',current,candidate))
        expect_refusal('negative_zero_parameter',lambda:owner.edit('negative-zero',active['current'],(1<<63).to_bytes(8,'little')))
        phase='actual_next_grid_rejection'
        rejected=owner.edit('reject-next-grid',active['current'],parameter(bundle.k+1))
        assert rejected['status']=='rejected'and rejected['live_parameter_publications']==0
        assert owner.current()==active
        gate=json.loads(owner._read(rejected['quality']))
        learned=[r for r in gate['laws']if r['law']=='learned_exact'][0]['decoded']['rows'][0]
        assert learned['rejection_bits']&4 and learned['risk_delta_upper_q32']==1
        record('actual_next_grid_rejected',{'passed':True,'receipt':rejected,'learned':learned,
            'head_and_full_parent_parameter_unchanged':True,'not_exact_PMF_infeasibility':True})
        copied=out/'copied-owner';shutil.copytree(owner.root,copied)
        expect_refusal('copied_database_identity',lambda:open_owner(copied))
        phase='one_root_draw_and_complete_control_trace'
        episode=owner.begin_episode('actual-root-episode',active['current'],WORLD_SHA)
        count=native.sequence;again=owner.begin_episode('actual-root-episode',active['current'],WORLD_SHA)
        assert again['draw']==episode['draw']and again['policy']==episode['policy']and native.sequence==count
        trace=[];cursor=0
        while True:
            key='trace-step-'+str(cursor);ticket=owner.action('actual-root-episode',key,cursor)
            assert ticket['policy']==episode['policy']
            assert ticket['action']==owner._read(episode['policy'])[ticket['node']]
            child=None if ticket['action']in(0,4,5)else bundle.nodes[ticket['node']]['branches'][str(ticket['action'])][0]['child']
            complete=owner.complete_action(key,child);again=owner.complete_action(key,child)
            assert again['replay']and native.sequence==count
            trace.append({'node':ticket['node'],'action':ticket['action'],'child':child})
            if complete['state']=='done':break
            cursor=complete['cursor'];assert cursor<=6
        record('one_root_selection_whole_trace',{'passed':True,'episode':episode,'trace':trace,
            'root_entropy_draws':1,'root_native_calls':1,'per_action_entropy_or_native_calls':0,
            'observations_are_legal_fixed_graph_fixtures':True,'new_payoff_samples':0})
        owner.begin_episode('pending-at-rollback',active['current'],WORLD_SHA)
        owner.action('pending-at-rollback','fenced-ticket',0)
        phase='postpublication_integrity_fault'
        corrupt=owner.root/'objects'/active['parameter']['sha256']
        before_bytes=corrupt.read_bytes();assert before_bytes==candidate
        with corrupt.open('wb')as stream:stream.write(parameter(bundle.k+1));stream.flush();os.fsync(stream.fileno())
        record('injected_published_parameter_corruption',{'passed':True,'generation':active['current'],
            'expected':pin(before_bytes),'observed':pin(corrupt.read_bytes()),'scope':'new isolated owner only'})
        expect_refusal('corrupt_current_unusable',owner.current)
        race=[]
        def race_and_lose(stage):
            if stage=='after_fence':
                ctx=multiprocessing.get_context('fork');parent,child=ctx.Pipe(duplex=False)
                def challenger():
                    try:
                        other=RootLotteryOwner(owner.root,bundle,authority,native,protocol['implementation'],save)
                        try:other.recover_integrity_failure('concurrent-recovery',active['current'])
                        finally:other.close()
                    except Refusal:child.send({'refused':True})
                    except BaseException as error:child.send({'unexpected':type(error).__name__})
                    else:child.send({'refused':False})
                    finally:child.close()
                proc=ctx.Process(target=challenger);proc.start();child.close()
                if not parent.poll(10):proc.terminate();proc.join();raise AssertionError('concurrent fence timeout')
                value=parent.recv();proc.join(10);parent.close()
                assert proc.exitcode==0 and value=={'refused':True};race.append(value)
            if stage=='after_commit':raise Injected('qualification: recovery committed reply lost')
        owner.fault=race_and_lose;phase='original_owner_fenced_parent_recovery'
        try:owner.recover_integrity_failure('restore-verified-safe',active['current'])
        except Injected:pass
        else:raise AssertionError('recovery lost-reply injection missing')
        assert race==[{'refused':True}]
        count=native.sequence;owner.close();owners.remove(owner);owner=open_owner(out/'main-owner')
        restored=owner.recover_integrity_failure('restore-verified-safe',active['current'])
        assert restored['replay']and native.sequence==count
        restored_current=owner.current()
        assert restored_current['k']==0 and restored_current['current']['generation']>active['current']['generation']
        assert restored_current['current']['epoch']>active['current']['epoch']
        assert owner._read(restored_current['parameter'])==parameter(0)
        record('published_complete_parent_recovery',{'passed':True,'receipt':restored,'current':restored_current,
            'concurrent_recovery_refused':True,'new_native_on_replay':0,
            'restored_policy_is_support_safe_not_E6':True,'original_bad_artifact_preserved':True})
        expect_refusal('old_action_ticket_fenced',lambda:owner.complete_action('fenced-ticket',None))
        expect_refusal('old_root_episode_fenced',lambda:owner.begin_episode('pending-at-rollback',active['current'],WORLD_SHA))
        expect_refusal('stale_alternate_recovery',lambda:owner.recover_integrity_failure('stale-recovery',active['current']))
        expect_refusal('missing_failure_trigger',lambda:owner.recover_integrity_failure('no-trigger',restored_current['current']))
        phase='isolated_unknown_draw_and_manifest_faults'
        clone=out/'fault-bundle';shutil.copytree(HERE/'bundle',clone)
        cb=Bundle(clone,bundle.sha256);cq=QualityAuthority(cb,native)
        fault_owner=open_owner(out/'fault-owner',bundle=cb,authority=cq,create=True)
        fault_owner.edit('initialize-safe',{'generation':0,'epoch':0},parameter(0),initialize=True)
        fc=fault_owner.current()['current']
        for where,key in [('before_entropy','no-redraw-before'),('after_draw','no-redraw-after')]:
            def stop(stage,target=where):
                if stage==target:raise Injected('qualification: root boundary interrupted')
            fault_owner.fault=stop;count=native.sequence
            try:fault_owner.begin_episode(key,fc,WORLD_SHA)
            except Injected:pass
            else:raise AssertionError('root boundary fault absent')
            row=fault_owner.db.execute('SELECT state,body FROM episodes WHERE key=?',(key,)).fetchone()
            body=json.loads(row['body']);assert native.sequence==count
            expect_refusal(key,lambda key=key:fault_owner.begin_episode(key,fc,WORLD_SHA))
            record(key+'_persistent_intent',{'passed':True,'state':row['state'],
                'entropy_bound':body['entropy_draw_range'],'native_bound':body['native_call_range'],
                'actual_fixture_native_calls':0,'no_automatic_redraw':True})
        original=(clone/'safe.policy').read_bytes()
        def replace_after_gate(stage):
            if stage=='after_gate':
                with (clone/'safe.policy').open('wb')as f:f.write(bytes([original[0]^1])+original[1:]);f.flush();os.fsync(f.fileno())
        fault_owner.fault=replace_after_gate
        try:fault_owner.edit('manifest-replaced',fc,candidate)
        except ValueError:pass
        else:raise AssertionError('mid-gate complete-policy replacement accepted')
        rawhead=fault_owner._head();assert {k:rawhead[k]for k in fc}==fc
        # Restore only our deliberately corrupted, newly copied fault fixture.
        # The actual owner and its forensic corrupt parameter remain untouched.
        with (clone/'safe.policy').open('wb')as f:f.write(original);f.flush();os.fsync(f.fileno())
        assert fault_owner.current()['k']==0
        expect_refusal('unknown_edit_not_replayed',lambda:fault_owner.edit('manifest-replaced',fc,candidate))
        record('mid_gate_replacement_no_publication',{'passed':True,'current':fault_owner.current(),
            'operation_status':'unknown','live_or_production_owner':False,
            'failed_new_generation_never_published':True})
        assert native.sequence==native.completed==17
        for o in owners:assert o.db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        result.update(completed=True,phase='qualified',checks=checks,native_calls_range=[17,17],
            root_OS_entropy_draw_range=[3,3],administrative_UUIDs_created=2,
            complete_parameter_publications=4,original_E6_weight_updates=0,
            logical_control_episodes_started=4,complete_fixture_control_traces=1,
            actual_payoff_samples=0,source_bundle=pin((HERE/'bundle/MANIFEST.json').read_bytes()),
            final_main_owner=restored_current,
            unknown_fault_fixture_scope='two isolated episode boundaries and one uncommitted manifest fault; no live/prod jobs',
            policy_scope='same root choice at every node; graph observations are fixtures, not scientific payoff samples')
    except BaseException as error:
        result.update(phase=phase,error={'type':type(error).__name__,'detail':'retained private traceback'},
            native_completed_observed=native.completed,native_calls_started_observed=native.sequence,checks=checks)
        save(out/'TRACEBACK.txt',traceback.format_exc().encode())
    finally:
        for owner in owners:
            try:owner.close()
            except Exception:pass
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(self_cpu_ns=time.process_time_ns()-start,wall_ns=time.monotonic_ns()-wall,
            children_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime)
        writer.release_reserve();save(out/'RESULT.json',result)
        print(json.dumps({k:result[k]for k in('completed','phase','native_calls_range','self_cpu_ns','wall_ns')},sort_keys=True))
    if not result['completed']:raise SystemExit(1)


if __name__=='__main__':main()
