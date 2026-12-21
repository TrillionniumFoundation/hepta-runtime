"""Derive native-policy constancy and interval wire data from completed traces.

No model, inverse, projection or value calls. The report is scoped to the exact
sequential native numeric profile, not universal equivalence to BLAS.
"""
import argparse,hashlib,json,sys
from pathlib import Path

def sha(raw): return hashlib.sha256(raw).hexdigest()
def save(path,obj):
    raw=(json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n').encode()
    with open(path,'xb') as f:f.write(raw)
    return dict(bytes=len(raw),sha256=sha(raw))
def main(args):
    inputs=Path(args.private_inputs).resolve(); execution=Path(args.execution).resolve()
    sys.dont_write_bytecode=True;sys.path.insert(0,str(inputs/'original/preparation/source'))
    from state_trace_codec import decode_state
    gr=(execution/'GEOMETRY_DOMAINS.json').read_bytes();g=json.loads(gr)
    raw=(execution/'NEW_STATE_RECORDS.bin').read_bytes()
    assert len(raw)==319*28416
    domains=[r['original_rank_interval'] for r in g['families']]
    policies={i:[] for i,d in enumerate(domains) if d is not None};states=[];partial=[]
    for i in range(319):
        record,hidden=decode_state(raw[i*28416:(i+1)*28416],g['families'],sha(gr))
        axis=[[None,None] for _ in range(147)]
        for f in record['families']:
            c=f['coordinate'];domain=f['original_domain'];winning=f['target_winning_interval']
            axis[c]=[f['inner'],f['outer']];row=record['shared_rows'][c//49]
            if winning is not None and winning!=domain:partial.append([i,c,domain,winning])
            if f['inverse_trace']['kind']=='only_target_legal' or winning==domain: action=row['target']
            else: action=row['fixed_winner']
            policies[c].append(action)
        states.append(axis)
    pin=save(args.interval_output,dict(domains=domains,states=states))
    parent=list((execution/'parent_ACTIONS.u8').read_bytes());r3=list((execution/'reference_r3_ACTIONS.u8').read_bytes())
    summary=dict(states=319,nonempty_families=len(policies),prior_empty_families=147-len(policies),
        nontrivial_policy_cut_records=len(partial),partial_cuts=partial,
        all95_entire_domains_have_constant_policy=not partial,unique_family_policies=len({tuple(v) for v in policies.values()}),
        all95_entire_domains_same_as_parent=not partial and all(v==parent for v in policies.values()),
        all95_entire_domains_same_as_R3=not partial and all(v==r3 for v in policies.values()),
        basis='new complete native-dependent STATE records; whole-domain winner intervals',
        numeric_profile='seq48 binary64 RNE separate multiply/add bias last',
        universal_original_BLAS_equivalence_proven=False,other_world_or_NDU_adoption_claim=False,
        interval_export=pin,source_complete_states_sha256=sha(raw),source_geometry_sha256=sha(gr))
    save(args.certificate_output,summary);print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('private-inputs','execution','interval-output','certificate-output'):p.add_argument('--'+k,required=True)
    main(p.parse_args())
