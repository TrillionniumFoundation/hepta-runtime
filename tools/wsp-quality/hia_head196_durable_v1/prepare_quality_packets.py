"""Transport two registered joint-QP minus E6 pooled rows without changing bounds."""
import argparse,hashlib,json,os
from pathlib import Path
from fractions import Fraction
from quality_packet import compile_packet,DIRECTIONS

EXPORT_SHA='8a346a03e718133702dca6643351a3d488d9ef66cdeb9e3668e09bf8c9406c76'

def identity(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def canonical(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def read(path):
    raw=path.read_bytes();return json.loads(raw),identity(raw)
def save(path,obj):
    raw=canonical(obj)
    with path.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return identity(raw)

def main():
    p=argparse.ArgumentParser();p.add_argument('--origins',type=Path,required=True);p.add_argument('--inputs',type=Path,required=True)
    a=p.parse_args();root=a.origins
    export,ep=read(root/'JOINT_POOLED_QUALITY.private.json');assert ep['sha256']==EXPORT_SHA
    report,rp=read(root/'PAIRED_STATISTICS.json');binding,bp=read(root/'STATISTICAL_BINDING.json')
    freeze,fp=read(root/'NINE_FREEZE.private.json');started,sp=read(root/'HOLDOUT_STARTED.private.json')
    result,xp=read(root/'RESULT.private.json')
    for value,name in [(rp,'statistics_source'),(bp,'binding_source'),(fp,'freeze_source'),(sp,'start_source'),(xp,'complete_result_source')]:
        assert value==export[name]['identity']
    assert report['binding']==binding
    binding_hash=identity(json.dumps(binding,sort_keys=True,separators=(',',':')).encode())['sha256']
    assert binding_hash==report['binding_sha256']==export['canonical_binding_sha256']
    assert report['interval_coordinates']==binding['family_size']==export['family_size']==109080
    assert report['pairs']==binding['expected_pairs']==export['paired_sample_size']==512
    assert len(report['summaries'])==216
    assert export['direction']=={'mean':'candidate minus parent','risk':'parent loss CVaR95 minus candidate','calls':'parent expected task decisions minus candidate','J':'candidate minus parent'}
    assert export['bounds_not_negated_or_direction_reversed'] and export['external_provenance_verified_by_export'] is False
    assert result['passed'] and result['production_eligible'] is False
    assert started['freeze']==fp==result['freeze']
    frozen=freeze['candidate_frozen_unix_ns'];start=started['holdout_started_unix_ns']
    assert frozen==export['candidate_frozen_unix_ns']==result['candidate_frozen_unix_ns']
    assert start==export['holdout_started_unix_ns']==result['holdout_started_unix_ns'] and frozen<start
    for role,key in [('joint_b17_q','candidate_checkpoint'),('e6','parent_checkpoint')]:
        assert freeze['request']['models'][role]==export[key]
        assert started['policies'][role]==result['models'][role]==export[key]['identity']
    method=freeze['request']['statistics'];assert method==export['method']
    assert identity((root/'nine_readout_statistics.py').read_bytes())==method['identity']
    method_id=method['class']+':sha256:'+method['identity']['sha256']
    assert binding['confidence_failure_alpha']=='1/1000'
    entries=[]
    for law in ('learned','independent'):
        selected=[r for r in report['summaries'] if r['cohort']=='pooled' and r['law']==law and r['candidate']=='joint_b17_q' and r['parent']=='e6']
        exported=[r for r in export['rows'] if r['law']==law]
        assert len(selected)==1 and selected==exported
        row=selected[0];assert row['independent_observations']==512 and row['finite_sample_inequalities_pass'] is False
        lower={k:row['lower_bounds']['J' if k=='j' else k] for k in ('mean','risk','calls','j')}
        assert all(Fraction(v)<0 for v in lower.values())
        contract={'schema':'hepta.wsp.holdout-quality-contract.v1',
            'comparison_id':'nine-readout-v1/'+law+'/pooled/joint_b17_q-minus-e6',
            'parent_sha256':export['parent_checkpoint']['identity']['sha256'],
            'candidate_sha256':export['candidate_checkpoint']['identity']['sha256'],
            'selection_sha256':fp['sha256'],'holdout_sha256':xp['sha256'],'family_sha256':binding_hash,
            'directions':DIRECTIONS,'bound_method_id':method_id,
            'candidate_frozen_unix_ns':frozen,'holdout_started_unix_ns':start,
            'statistical_unit':binding['pooled_unit'],'simultaneous_family_size':109080,
            'maximum_familywise_alpha':'1/1000','minimum_j_improvement':'0',
            'transport_contract_constructed_after_completed_frozen_study':True,
            'holdout_identity_kind':'complete result receipt, not an independent proof of every underlying world',
            'native_gate_grants_deployment_authority':False}
        cp=save(a.inputs/('QUALITY_CONTRACT_'+law+'.json'),contract)
        evidence={k:contract[k] for k in ('comparison_id','parent_sha256','candidate_sha256','selection_sha256','holdout_sha256','family_sha256','directions','bound_method_id','candidate_frozen_unix_ns','holdout_started_unix_ns','statistical_unit','simultaneous_family_size')}
        evidence.update(schema='hepta.wsp.simultaneous-lower-bounds.v1',contract_sha256=cp['sha256'],
            familywise_alpha='1/1000',improvement_lower_bounds=lower,
            original_report=rp,registered_row_locator={'law':law,'cohort':'pooled','candidate':'joint_b17_q','parent':'e6'},
            original_export=ep,original_binding_file=bp,external_provenance_verified_by_adapter=False)
        ev=save(a.inputs/('QUALITY_EVIDENCE_'+law+'.json'),evidence)
        packet=compile_packet((a.inputs/('QUALITY_CONTRACT_'+law+'.json')).read_bytes(),
                              (a.inputs/('QUALITY_EVIDENCE_'+law+'.json')).read_bytes(),expected_evidence_sha256=ev['sha256'])
        assert packet['expected_mask']==30 and not packet['numeric_gate_passes']
        pp=save(a.inputs/('QUALITY_PACKET_'+law+'.json'),packet)
        entries.append({'law':law,'contract':cp,'evidence':ev,'packet':pp,
                        'original_lower_bounds':row['lower_bounds'],'native_argument_hex':packet['argument_hex'],
                        'expected_mask':packet['expected_mask'],'direction_reversed_or_bound_negated':False})
    audit={'schema':'hepta.wsp.head196-registered-quality-transport.v1','source':identity(Path(__file__).read_bytes()),
           'original_export':ep,'original_statistics':rp,'binding_file':bp,'canonical_binding_sha256':binding_hash,
           'freeze':fp,'start':sp,'completed_holdout_result':xp,'method_source':method['identity'],
           'family_size':109080,'paired_samples':512,'rows':entries,
           'both_registered_laws_retained':True,'statistics_reestimated':False,'native_execution':False,
           'external_statistical_validity_verified':False,'production_authorized':False}
    ip=save(a.inputs/'QUALITY_TRANSPORT.public.json',audit)
    print(json.dumps({'passed':True,'rows':2,'expected_masks':[30,30],'transport':ip},sort_keys=True))
if __name__=='__main__':main()
