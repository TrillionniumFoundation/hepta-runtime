"""Actual fixed-reference MCP owner calls against unchanged, pinned model inputs.

The original disclosed pair is a positive implementation control. The first
already-drawn pair of the later sealed 64-world run is a negative implementation
control. No new draw, policy selection or quality generalization is performed.
"""
from pathlib import Path
import copy
import gzip
import hashlib
import json
import os
import struct
import sys
import time
import traceback

from mcp_transport import Client, encoded
from owned_cleanup import cleanup_owned

TOOL = 'weight_policy_semantic_roundtrip'
PROFILE = 'hepta.joint-renewal.fit53-fixed-reference-policy-delta-guard.v1'
PACKET_SHA = '776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7'
TRAINED_SHA = '608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937'
COMBINED_SHA = '1ef287f2a0bbe286116d85167541371377b3e17a6e18846c4447d5e9d9d109f7'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(path, expected, limit):
    before = path.stat()
    assert path.is_file() and not path.is_symlink() and before.st_size <= limit
    raw = path.read_bytes()
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert sha(raw) == expected, str(path)
    return raw


def words(raw):
    n = json.loads(raw)['network']
    values = [x for row in n['w1'] for x in row] + n['b1'] + [x for row in n['w2'] for x in row] + n['b2']
    assert len(values) == 4324
    return struct.pack('<4324d', *values)


def overlay(raw):
    body = words(raw)
    header = encoded({'__metadata__': {'schema': 'hepta.fit53.lossless-network-overlay.v1',
        'original_checkpoint_json': raw.decode(), 'original_checkpoint_sha256': sha(raw)},
        'network.f64': {'dtype':'F64','shape':[4324],'data_offsets':[0,len(body)]}})
    header += b' ' * ((-len(header)) % 8)
    return struct.pack('<Q',len(header)) + header + body


def owner_files(state):
    result = {}
    for sub in ['weight-artifacts-v1', 'weight-guard-journal-v1']:
        root = state/sub
        if root.exists():
            for p in sorted(root.rglob('*')):
                if p.is_file():
                    result[str(p.relative_to(state))] = sha(p.read_bytes())
    return result


def main():
    task = Path(sys.argv[1])
    plan_raw = (task/'STDIO_PLAN_V1.json').read_bytes()
    assert sha(plan_raw) == sys.argv[2]
    plan = json.loads(plan_raw)
    output = task/'stdio-v1'
    output.mkdir(mode=0o700)
    os.umask(0o077)
    transcript, client = [], None
    report = {'schema':'hepta.fit53-reference-owner-stdio.v1','status':'RUNNING',
        'plan_sha256':sha(plan_raw),'binary_sha256':plan['binary_sha256'],
        'implementation_sha256':plan['implementation_sha256'], 'roundtrips':{},
        'checks':[], 'new_worlds_drawn':0,'model_refits':0,'separate_patch_restore_rpcs':0,
        'active_model_modified':False,'production_eligible':False,
        'all_state_net_gain_or_global_NDU_claimed':False,'market_law_authenticated':False}
    started = time.monotonic()
    def check(name, value):
        report['checks'].append({'name':name,'passed':bool(value)})
        assert value, name
    try:
        binary = Path(plan['binary_path'])
        check('bounded_exact_cli_size',0 < plan['binary_bytes'] <= 512*1024**2)
        pinned(binary, plan['binary_sha256'], plan['binary_bytes'])
        reference = Path(plan['reference_task'])
        inputs = reference/'inputs'
        base = pinned(inputs/'trained_q_trained_b.json', TRAINED_SHA, 1024**2)
        candidate = pinned(inputs/'compiled_q_compiled_b.json', COMBINED_SHA, 1024**2)
        derived = pinned(inputs/'derived_q_trained_b.json',
            'd64fe724e54a73aed5ae4bb638e8b2f0ffd2168668016b038cfd57d5b72b8f0c', 1024**2)
        packet = pinned(reference/'qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json',PACKET_SHA,512*1024)
        old_result = json.loads(pinned(reference/'actual-v1/RESULT.json',
            '6b59b477f74244ba2c85485c019ea7440f87847a30dbe92296e6c9e020921b86',1024**2))
        old_worlds = []
        for name, expected in [('world_0000_PUBLIC.json','1b51c51f450a0c4acea6c8b20750aa0a9dbf89762d505b797952dc96c160caab'),
                               ('world_0032_PUBLIC.json','16cf08ada19c85c54116326ec6492119b8e9704a67852dd6c14e31ee04c1ef2d')]:
            raw=pinned(inputs/name,expected,16*1024)
            old_worlds.append({'public_json':raw.decode(),'expected_public_sha256':expected})
        new_raw=pinned(Path(plan['new_pair_request_path']),
            '1a7acbc0ad17c1f673d2e064c22f4c0dcce17360e6d4d73575e15cf3b0cfc49e',2*1024**2)
        new_request=json.loads(new_raw)
        check('new_pair_uses_identical_frozen_model_and_environment_bytes',
            new_request['original_json'].encode()==base and new_request['candidate_json'].encode()==candidate
            and new_request['environment_reference_json'].encode()==packet)
        new_worlds=new_request['worlds']
        check('first_existing_pair_pins', [sha(w['public_json'].encode()) for w in new_worlds] == [
            '1a4c48518f3b896f99dc15fc5fa62b9dabe9909f420de92360ebad66fb43a604',
            '339a002dd53c0e37711dd3f7ece79be3867d6e2b1c287a11956d60315baf970d'])
        new_response=json.loads(pinned(Path(plan['new_pair_response_path']),
            'b2eddbb38afea0cc6704b99f0244380ffb30ace4ad3d580b7b6809486a812fac',2*1024**2))
        fixture=output/'fixtures';state=output/'state'
        fixture.mkdir(mode=0o700);state.mkdir(mode=0o700)
        source=fixture/'true-trained.safetensors';original=overlay(base);source.write_bytes(original);source.chmod(0o600)
        wrong_source=fixture/'derived-baseline.safetensors';wrong_bytes=overlay(derived);wrong_source.write_bytes(wrong_bytes);wrong_source.chmod(0o600)
        report['true_trained_overlay']={'bytes':len(original),'sha256':sha(original),'checkpoint_sha256':TRAINED_SHA}
        policy=output/'runtime.json';policy.write_bytes(encoded({'state_dir':str(state),'controller_workspace_roots':[str(fixture)],
            'hosts':{'disabled_fixture':{'ssh_target':'never-connect.invalid','platform':'linux','remote_state_dir':str(output/'never-launch'),
             'allow_execute':False,'allow_pty':False,'allow_write':False,'allow_job_network':False,'allow_detached_fallback':False}},'weight_workers':{}}));policy.chmod(0o600)
        check('qualified_runtime_thread_stack',plan['runtime_env']=={'RUST_MIN_STACK':'16777216','TOKIO_WORKER_THREADS':'2'})
        os.environ.update(plan['runtime_env'])
        report['qualified_runtime_env']=plan['runtime_env']
        client=Client(binary,policy,fixture,output,1,transcript)
        listing=client.rpc('tools/list',{})['result']
        tools={x['name']:x for x in listing['tools']}
        check('registered_existing_policy_tool', TOOL in tools)
        schema=tools[TOOL]['inputSchema']
        check('typed_reference_schema_present','environment_reference' in schema['properties'])
        (output/'TOOL_SCHEMA.json').write_bytes(encoded(tools[TOOL]))
        report['tool_count']=len(tools);report['tool_schema_sha256']=sha(encoded(tools[TOOL]))
        common={'operation':'roundtrip','profile':PROFILE,'expected_implementation_sha256':plan['implementation_sha256'],
            'environment_reference':{'packet_json':packet.decode(),'expected_packet_sha256':PACKET_SHA},
            'path':str(source),'expected_sha256':sha(original),'checkpoint_json':base.decode(),'expected_checkpoint_sha256':TRAINED_SHA,
            'candidate_checkpoint_json':candidate.decode(),'expected_candidate_checkpoint_sha256':COMBINED_SHA,
            'worlds':old_worlds,'maximum_update_l2_norm':128.,'declared_edit_cost':0.,'minimum_net_gain':0.}
        def roundtrip(label, args, expected_quality, accepted):
            result=client.call(TOOL,args)
            check(label+'_quality_equals_prior_independent_reader',encoded(result['quality'])==encoded(expected_quality))
            check(label+'_accepted',result['accepted'] is accepted)
            check(label+'_durable_completion',result['current_durable_completion'] is True)
            check(label+'_restoration_verified',result['restored_original_bytes'] is True)
            check(label+'_full_source_unchanged',source.read_bytes()==original)
            restored=Path(result['restoration']['artifact_path']);patched=Path(result['candidate']['artifact_path'])
            check(label+'_owner_paths_confined',restored.is_relative_to(state) and patched.is_relative_to(state))
            check(label+'_full_inverse_bytes',restored.read_bytes()==original)
            check(label+'_actual_candidate_parameter_bytes',patched.read_bytes()==original[:-34592]+words(args['candidate_checkpoint_json'].encode()))
            check(label+'_fixed_environment_label',result['quality']['environment_reference_sha256']==PACKET_SHA)
            check(label+'_no_adoption',result['production_eligible'] is False and result['incumbent_adoption'] is False)
            (output/(label+'.json')).write_bytes(encoded(result))
            report['roundtrips'][label]={'receipt_sha256':sha(encoded(result)),'accepted':accepted,'quality':result['quality'],
                'journal_id':result['journal_id'],'intent_sha256':result['intent_sha256'],'completion_sha256':result['completion_sha256'],
                'semantic_sha256':result['semantic_sha256'],'restored_original_bytes':True}
            return result
        positive=roundtrip('old_disclosed_pair_positive',common,
            old_result['models']['compiled_q_compiled_b']['quality'],True)
        replay=roundtrip('completed_request_replay',common,
            old_result['models']['compiled_q_compiled_b']['quality'],True)
        check('completion_replay_semantic_identity',positive['completion_sha256']==replay['completion_sha256']
            and positive['semantic_sha256']==replay['semantic_sha256'] and replay['completed_request_revalidated'])
        local_negative=dict(common,candidate_checkpoint_json=derived.decode(),expected_candidate_checkpoint_sha256=sha(derived))
        n=roundtrip('positive_mean_local_loss_rejected',local_negative,
            old_result['models']['derived_q_trained_b']['quality'],False)
        check('positive_mean_still_rejected',n['quality']['uniform_cohort_mean_gross_gain']['lo']>0
            and not n['quality']['all_state_gross_noninferiority'])
        new_args=dict(common,worlds=new_worlds)
        fresh=roundtrip('already_sealed_first_new_pair_rejected',new_args,new_response['quality'],False)
        check('new_worlds_bound_in_distinct_journal',fresh['journal_id']!=positive['journal_id'])
        check('negative_pair_complete_coverage',fresh['quality']['complete_requested_cohort_evaluated']
            and fresh['quality']['worlds_checked']==2)
        prior_files=owner_files(state)
        for name,bad in [
            ('rebound_reference',dict(common,environment_reference={'packet_json':packet.decode()+' ','expected_packet_sha256':sha(packet+b' ')})),
            ('wrong_baseline_overlay',dict(common,path=str(wrong_source),expected_sha256=sha(wrong_bytes))),
            ('old_profile_with_reference',dict(common,profile='hepta.joint-renewal.normalized-policy-delta-guard.v1')),
        ]:
            refusal=client.call(TOOL,bad,expect_error=True)
            (output/(name+'.json')).write_bytes(encoded(refusal))
            check(name+'_no_artifact_or_journal_effect',owner_files(state)==prior_files)
        check('no_separate_patch_or_restore_rpcs',all(r.get('request',{}).get('params',{}).get('name')
            not in ['weight_artifact_patch','weight_artifact_restore'] for r in transcript))
        client.close();check('owned_runtime_normal_eof',client.process.returncode==0)
        report['status']='PASS'
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
    finally:
        if client is not None:
            report['cleanup']=cleanup_owned(client)
        raw=encoded(transcript)
        (output/'RPC_TRANSCRIPT.json.gz').write_bytes(gzip.compress(raw,mtime=0))
        report['rpc_count']=sum('request' in x for x in transcript)
        report['transcript_sha256']=sha(raw);report['compressed_transcript_sha256']=sha((output/'RPC_TRANSCRIPT.json.gz').read_bytes())
        report['wall_seconds']=time.monotonic()-started
        (output/'RESULT.json').write_bytes(encoded(report))
        print(json.dumps({'status':report['status'],'checks':len(report['checks']),'rpc_count':report['rpc_count'],
            'wall_seconds':report['wall_seconds'],'error':report.get('error')},sort_keys=True))
    return 0 if report['status']=='PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
