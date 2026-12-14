"""Load four SHA-bound private WSP31 members; no model or solver calls."""
import io
import json
import numpy as np
from bindings import read_bound,require,sha
from full_forward import metric_summary

KEYS=('features','logits','labels','row_ids','prediction','correct','ce','brier')


def load_retained(root,name,protocol,inputs):
    binding=protocol['retained_inputs'][name]
    raw=read_bound(root,binding['baseline'])
    raw_selection=read_bound(root,binding['selection'])
    retained=json.loads(raw_selection)
    baseline={}
    expected_keys={s+'__'+k for s in ('fit','development') for k in KEYS}
    with np.load(io.BytesIO(raw),allow_pickle=False) as data:
        require(set(data.files)==expected_keys,'Unexpected retained baseline arrays')
        for split,n,indices in (('fit',5999,inputs['fit_indices']),
                                ('development',1495,inputs['dev_indices'])):
            item={key:data[split+'__'+key] for key in KEYS}
            for key,a in item.items():
                shape=(n,8) if key=='features' else (n,10) if key=='logits' else (n,)
                dtype=np.dtype('bool') if key=='correct' else np.dtype('int64') if key in ('labels','row_ids','prediction') else np.dtype('float64')
                require(a.shape==shape and a.dtype==dtype,'Retained array shape/dtype: '+split+'/'+key)
                require(np.isfinite(a).all(),'Nonfinite retained array')
            require(np.array_equal(item['row_ids'],indices),'Retained original row order differs')
            require(np.array_equal(item['labels'],inputs['rows'][indices,-1].astype(np.int64)),
                    'Retained labels differ from bound train-only rows')
            require(np.array_equal(item['prediction'],np.argmax(item['logits'],axis=1)),
                    'Retained first-max prediction mismatch')
            require(np.array_equal(item['correct'],item['prediction']==item['labels']),
                    'Retained correctness mismatch')
            require(metric_summary(item)==binding['baseline_metrics'][split],
                    'Retained baseline metrics/word hashes differ')
            for a in item.values():a.setflags(write=False)
            baseline[split]=item
    features=np.concatenate([baseline[s]['features'] for s in ('fit','development')])
    labels=np.r_[baseline['fit']['labels'],baseline['development']['labels']]
    ids=np.r_[baseline['fit']['row_ids'],baseline['development']['row_ids']]
    protected=np.asarray(retained['protected_concatenated_positions'],dtype=np.int64)
    expected=np.flatnonzero(np.r_[baseline['fit']['correct'],baseline['development']['correct']])
    require(np.array_equal(protected,expected),'Retained R differs from its own original baseline')
    require(np.array_equal(ids[protected],retained['protected_original_row_ids']),
            'Retained protected row IDs differ')
    require(len(protected)==binding['protected_rows'],'Retained R count differs')
    require(retained['baseline_exact_prediction_disagreement_positions']==[],
            'Original exact-affine baseline qualification did not pass')
    target=retained['target_fit_position']
    require(isinstance(target,int) and 0<=target<5999,'Invalid retained target position')
    require(int(baseline['fit']['row_ids'][target])==0 and retained['target_original_row_id']==0,
            'Frozen original target row differs')
    require(not bool(baseline['fit']['correct'][target]),'Frozen E was not originally wrong')
    selection=dict(features=features,labels=labels,original_ids=ids,protected=protected,
        target=target,target_original_row_id=0)
    for a in selection.values():
        if isinstance(a,np.ndarray):a.setflags(write=False)
    audit=dict(parent=name,baseline_artifact=binding['baseline'],selection_artifact=binding['selection'],
        protected_rows=len(protected),target_original_row_id=0,target_fit_position=target,
        baseline_metrics=binding['baseline_metrics'],new_baseline_forward_calls=0,
        cached_affine_replay_used_for_candidate_acceptance=False,
        official_test_arrays_deserialized=0,historical_private_archive_read=False,
        original_all_rows_exact_affine_qualification_reused=True)
    return baseline,selection,audit
