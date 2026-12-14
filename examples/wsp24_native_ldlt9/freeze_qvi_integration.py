"""Recovery binding for the preexisting fixed QVI backend/folding program."""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path

from api import sha

HERE = Path(__file__).resolve().parent
SCIENCE_PROTOCOL_SHA256 = 'a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--science-protocol',required=True,type=Path)
    parser.add_argument('--target',required=True,type=Path)
    parser.add_argument('--patch-target',required=True,type=Path)
    parser.add_argument('--output',type=Path,default=HERE/'QVI_INTEGRATION_FROZEN.json')
    args=parser.parse_args()
    science_bytes=args.science_protocol.read_bytes()
    if sha(science_bytes)!=SCIENCE_PROTOCOL_SHA256:
        raise ValueError('unexpected upstream scientific protocol')
    science=json.loads(science_bytes)
    numerical_bytes=(HERE/'PROTOCOL_FROZEN.json').read_bytes()
    numerical=json.loads(numerical_bytes)
    qualification_bytes=(HERE/'evidence/qualification.json').read_bytes()
    qualification=json.loads(qualification_bytes)
    recovery=json.loads((HERE/'RECOVERY_RECORD.json').read_bytes())
    if qualification['status']!='pass' or qualification['protocol_sha256']!=sha(numerical_bytes):
        raise ValueError('native numerical qualification is missing or not bound')
    for name,digest in numerical['source_sha256'].items():
        if sha((HERE/name).read_bytes())!=digest:
            raise ValueError('qualified numerical source changed')
    if sha((args.target/'build.json').read_bytes())!=numerical['build_receipt_sha256']:
        raise ValueError('native build differs from numerical protocol')
    if sha((args.target/'solver.so').read_bytes())!=numerical['native_image_sha256']:
        raise ValueError('native image differs from numerical protocol')
    patch_dir=HERE.with_name('wsp18_native_word_patch')
    patch_qualification=json.loads((patch_dir/'evidence/qualification.json').read_bytes())
    if patch_qualification['status']!='pass':
        raise ValueError('native word patch is not qualified')
    for name,digest in patch_qualification['source_sha256'].items():
        if sha((patch_dir/name).read_bytes())!=digest:
            raise ValueError('qualified word-patch source changed')
    patch_build_bytes=(args.patch_target/'build.json').read_bytes()
    patch_build=json.loads(patch_build_bytes)
    patch_image=sha((args.patch_target/'word_patch.so').read_bytes())
    if patch_image!=patch_build['build']['artifact_sha256'] or patch_image!=patch_qualification['native_image_sha256']:
        raise ValueError('qualified patch image differs')
    sources=list(numerical['source_sha256'])+['qvi_support.py','qvi_integration.py','freeze_qvi_integration.py','audit_qvi_origin.py']
    bindings={Path(item['path']).stem:item['sha256'] for item in science['source_bindings']
              if item['path'].endswith('.hcsnq')}
    plan=dict(schema='wsp24-qvi-backend-recovery-plan-v1',
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        registration='Recovered preexisting backend program and fixed gates. Original pre-packet timed plan was lost in reset; this new binding does not impersonate that original record. Packet identities are bound before actual native replay.',
        original_pre_packet_plan_sha256=recovery['original_identities_observed_in_tool_outputs']['qvi_integration_plan_sha256'],
        recovery_record_sha256=sha((HERE/'RECOVERY_RECORD.json').read_bytes()),
        science_protocol_sha256=SCIENCE_PROTOCOL_SHA256,
        numerical_protocol_sha256=sha(numerical_bytes),numerical_qualification_sha256=sha(qualification_bytes),
        source_sha256={name:sha((HERE/name).read_bytes()) for name in sources},
        solver_build_receipt_sha256=numerical['build_receipt_sha256'],solver_image_sha256=numerical['native_image_sha256'],
        patch_source_sha256=patch_qualification['source_sha256'],patch_image_sha256=patch_image,
        patch_build_receipt_sha256=sha(patch_build_bytes),parents=science['parents'],
        parent_sha256={parent:bindings[parent] for parent in science['parents']},
        split_rows=dict(fit=5999,dev=1495,test=3498),
        input_contract=dict(packet_bytes=1368,stored_A_includes_ridge=True,
            feature_source='Upstream source-bound numpy_oracle cache; no new physical forward in this replay',
            reference_artifacts='models/<parent>__parent/full_direct/full_gd.hcsnq',
            producer_receipt_protocol_sha256_required=SCIENCE_PROTOCOL_SHA256),
        numeric_gates={key:numerical['numeric_gates'][key] for key in
            ('exact_fraction_normalized_backward_error_at_most','hia_vs_numpy_lu_relative_inf_bound')},
        zero_represented_update='Preserve original word bits, including signed zero',
        fold='dW=delta[:8]/scale; db=delta[8]-mu@dW; add to original uncentered parent W,b',
        write_scope=dict(immutable_prefix_bytes=806,allowed_payload_word_range=[76,166],
            total_model_bytes=1526,patch='Qualified HIA exact-binary64 word apply and inverse',
            persistence='Private create-only output; no production artifact or model pointer'),
        behavior='Report all cached-feature argmax and logit differences; do not require equality, select an arm, relax a gate or retune on official-test results',
        readout='Original NumPy-oracle expression in64-row batches for metrics; separate ordered-host multiply/add diagnostic; neither is a new physical forward',
        claims_excluded=['New selected quality arm','Full physical forward rerun','New gradient step',
                         'Full native NDU','Production rollout','Guaranteed improvement over parent'])
    with args.output.open('x') as f:
        json.dump(plan,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(dict(protocol_sha256=sha(args.output.read_bytes()),source_files=len(sources),parents=plan['parents'])))


if __name__=='__main__':
    main()
