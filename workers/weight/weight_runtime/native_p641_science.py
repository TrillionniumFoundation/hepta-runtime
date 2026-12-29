"""Bind one predeclared, already evaluated v3 candidate; no Actor import."""
import json
from . import p641_words as p641

ARM = 'selected_direct'
CANDIDATE = {'bytes': 162022, 'sha256': 'aceda1cc5d8e85126374beba5f3684babda4ba3c10151e51eb9a104990dc8408'}
SEAL = '0425d40d619667f7815957ab610751bc04caf19b296a2c0e3a95eecfa7ee77f9'
MATERIALIZATION = 'cf25ff4f0f4929548fe4a2b453449860d42263b4de8aff0e08b7dc845b88501a'
RESULT = '88e0bf752fbae5a753fc5f19db8f42cc9c912aaa3ffa0f74d9e69067fdf14c08'


def check(files):
    if not __debug__:
        raise ValueError('fixed science certificates require Python without -O')
    before,candidate,learner,recipe = (files[k] for k in ('before','candidate','learner','recipe'))
    assert p641.pin(before)==p641.BASE_CHECKPOINT and p641.pin(candidate)==CANDIDATE
    assert p641.pin(files['seal'])['sha256']==SEAL
    assert p641.pin(files['materialization'])['sha256']==MATERIALIZATION
    assert p641.pin(files['result'])['sha256']==RESULT
    seal,materialization,result,rollback = (json.loads(files[k]) for k in ('seal','materialization','result','rollback'))
    assert materialization['seal_sha256']==result['seal_sha256']==SEAL
    assert result['materialization_sha256']==MATERIALIZATION and result['completed'] is True
    assert materialization['base']==p641.BASE_CHECKPOINT
    assert materialization['all_saved147_words_match_sealed_learner'] is True
    assert seal['selected'][ARM]==result['selected'][ARM]=='direct_l2_a0.5'
    sealed=seal['candidate_files'][ARM];full=materialization['full_checkpoints'][ARM]
    assert {k:full[k] for k in ('bytes','sha256')}==CANDIDATE
    assert full['edit']['base']==p641.BASE_CHECKPOINT and full['edit']['edited']==CANDIDATE
    assert p641.pin(learner)=={k:sealed[k] for k in ('bytes','sha256')}
    assert p641.pin(recipe)=={k:sealed['recipe'][k] for k in ('bytes','sha256')}
    network=p641.network_bytes(p641.decode(candidate));learner_model=p641.decode(learner)
    assert p641.network_bytes(learner_model)==network
    full_model=p641.decode(candidate);full_model.pop('nominal_raw')
    assert p641.canonical(full_model)==p641.canonical(learner_model)
    head_order=tuple(i for row in range(3) for i in (*range(4128+48*row,4128+48*(row+1)),4320+row))
    head=b''.join(network[i*8:(i+1)*8] for i in head_order)
    assert p641.pin(head)==full['saved_head']==sealed['saved_head']
    assert len(p641.records(p641.network_bytes(p641.decode(before)),network))==147
    assert full['edit']['actual_norm_squared']==sealed['edit']['actual_norm_squared']
    gates={law:result['finite_test_gates'][law][ARM] for law in ('learned','independent')}
    assert all(g=={'mean':True,'risk':False,'calls':False} for g in gates.values())
    rejected=rollback[ARM];assert result['rollback'][ARM]==rejected
    assert rejected['before']==rejected['after']==p641.BASE_CHECKPOINT
    assert rejected['staged_candidate']==CANDIDATE and rejected['status']=='rejected_and_restored_before_bytes'
    assert all(rejected['finite_test_failed_gates'][law]==['risk','calls'] for law in gates)
    assert result['production_adoption'] is False and materialization['production_adoption'] is False
    return {'arm':ARM,'candidate':CANDIDATE,'sealed_choice':'direct_l2_a0.5','seal_sha256':SEAL,
            'materialization_sha256':MATERIALIZATION,'prior_quality_result_sha256':RESULT,
            'decision':'REJECT','finite_test_gates':gates,'actual_norm_squared':full['edit']['actual_norm_squared'],
            'new_quality_evaluation':False,'prior_quality_engine':'original Python Actor on complete saved checkpoint',
            'scope':'checkpoint-identity reuse of an already completed finite-domain quality result'}
