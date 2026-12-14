"""Source/protocol and protected retained-input identities; standard library only."""
from pathlib import Path
import hashlib
import json
import sys

HERE=Path(__file__).resolve().parent
UPSTREAM=HERE.parent
PARENTS=['trained_raw','trained_anchored_folded']
PRIOR_PROTOCOL_SHA='f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57'


def require(ok,message):
    if not ok:raise ValueError(message)


def sha(body):return hashlib.sha256(body).hexdigest()


def read_bound(root,item):
    root=Path(root).resolve(strict=True)
    path=root/item['name']
    require(path.is_file() and not path.is_symlink(),'Expected regular bound file: '+item['name'])
    require(path.resolve().is_relative_to(root),'Bound input escapes root')
    body=path.read_bytes()
    require(len(body)==item['bytes'] and sha(body)==item['sha256'],
            'Bound file identity differs: '+item['name'])
    return body


def activate_upstream():
    path=str(UPSTREAM)
    if path not in sys.path:sys.path.insert(0,path)


def verify_source(protocol):
    for root,key in ((HERE,'source_sha256'),(UPSTREAM,'upstream_sha256'),
                     (HERE,'qualification_evidence_sha256')):
        for name,digest in protocol[key].items():
            p=root/name
            require(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root),
                    'Invalid sealed file: '+name)
            require(sha(p.read_bytes())==digest,'Sealed file differs: '+name)
    prior_raw=(UPSTREAM/'PROTOCOL_FROZEN.json').read_bytes()
    require(sha(prior_raw)==PRIOR_PROTOCOL_SHA,'Original protocol changed')
    require(protocol['prior_protocol_sha256']==PRIOR_PROTOCOL_SHA,'Wrong prior protocol')


def fixed_rules(protocol):
    require(protocol['parents']==PARENTS,'Parent order changed')
    fixed={'maximum_full_baselines':0,'maximum_conditional_full_candidates':2,
           'maximum_original_oracle_batch_calls':236,'maximum_examples_evaluated':14988,
           'maximum_highs_run_calls':4,'maximum_lp_attempts':2,'maximum_qp_attempts':2,
           'maximum_backpropagation_calls':0,'maximum_test_examples':0,
           'inner_deadline_seconds':1800,'full_forward_batch_size':64}
    for key,value in fixed.items():require(protocol[key]==value,'Fixed budget changed: '+key)
    require(protocol['tau']=='1/1048576' and protocol['physical_linf_radius']=='1',
            'Fixed physical domain changed')
    require(protocol['minimum_norm_gap_max']=='1/1073741824','QP gap gate changed')
    require(protocol['domain']=='closed_exact_affine_original_label','Unexpected domain')
    require(protocol['parent_interpolation'] is False,'Parent mixing is disabled')
    require(protocol['primary_gate']=='original_v1_plus_split_mean_ce_brier','Primary gate changed')
    require(protocol['secondary_gate']=='protected_per_row_brier','Secondary gate changed')
    require(protocol['machine_gate_epsilon']==0,'Machine gate epsilon changed')
    require(protocol['baseline_reuse'] is True,'Retained baseline required')
    require(protocol['target_original_row_ids']=={p:0 for p in PARENTS},'Target row changed')
    require(protocol['hia_in_scientific_selection'] is False,'HIA is separate post-candidate validation')


def read_prior_protocol():
    body=(UPSTREAM/'PROTOCOL_FROZEN.json').read_bytes()
    require(sha(body)==PRIOR_PROTOCOL_SHA,'Original protocol identity differs')
    return json.loads(body)
