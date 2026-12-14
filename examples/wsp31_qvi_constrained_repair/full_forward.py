"""Original full-QVI forward and strict finite-sample gates; no optimizer."""
from fractions import Fraction as F
import hashlib
import time
import numpy as np


def sha_array(a):
    return hashlib.sha256(np.ascontiguousarray(a).tobytes()).hexdigest()


def require(ok,message):
    if not ok:raise ValueError(message)


class ForwardBudget:
    def __init__(self,maximum=472):
        self.maximum=maximum;self.attempted=0;self.completed=0
        self.examples_attempted=0;self.examples_completed=0;self.evaluations=[]

    def begin(self,parent,phase):
        key=(parent,phase)
        require(phase in ('baseline','candidate'),'Unexpected forward phase')
        require(key not in self.evaluations,'Full evaluation cannot be repeated')
        require(len(self.evaluations)<4,'Full evaluation budget exhausted')
        self.evaluations.append(key)

    def before_batch(self,n):
        require(self.attempted<self.maximum,'Original oracle batch budget exhausted')
        self.attempted+=1;self.examples_attempted+=n

    def after_batch(self,n):
        self.completed+=1;self.examples_completed+=n

    def summary(self):
        return dict(maximum_original_oracle_batch_calls=self.maximum,
            original_oracle_batch_calls_attempted=self.attempted,
            original_oracle_batch_calls_completed=self.completed,
            examples_attempted=self.examples_attempted,examples_completed=self.examples_completed,
            full_model_evaluations=[dict(parent=a,phase=b) for a,b in self.evaluations],
            backpropagation_calls=0,official_test_examples=0)


def scores(logits,labels):
    # Original split-sized NumPy expression; not a historical feature replay.
    shifted=logits-logits.max(axis=1,keepdims=True)
    exponential=np.exp(shifted);normalizer=exponential.sum(axis=1)
    probability=exponential/normalizer[:,None]
    ce=np.log(normalizer)-shifted[np.arange(len(labels)),labels]
    brier=np.sum((probability-np.eye(10)[labels])**2,axis=1)
    prediction=np.argmax(logits,axis=1);correct=prediction==labels
    require(np.isfinite(ce).all() and np.isfinite(brier).all(),'Nonfinite score')
    return dict(prediction=prediction,correct=correct,ce=ce,brier=brier)


def metric_summary(item):
    good=item['correct']
    return dict(rows=len(good),correct=int(good.sum()),accuracy=float(good.mean()),
        cross_entropy=float(item['ce'].mean()),brier=float(item['brier'].mean()),
        logits_f64le_sha256=sha_array(item['logits'].astype('<f8')),
        features_f64le_sha256=sha_array(item['features'].astype('<f8')),
        predictions_sha256=sha_array(item['prediction'].astype('<i8')))


def run_full(oracle,params,rows,split_indices,unique_inputs,budget,parent,phase):
    budget.begin(parent,phase);before=budget.attempted
    wall,cpu=time.perf_counter(),time.process_time()
    output={};mass_error=0.;minimum_probability=1.
    for split in ('fit','development'):
        indices=split_indices[split];source=rows[indices];unique=unique_inputs(source)
        features=[];logits=[]
        for start in range(0,len(unique),64):
            sequence=np.repeat(unique[start:start+64],10,axis=1).astype(np.float64)
            budget.before_batch(len(sequence))
            item=oracle.forward(params,sequence,arm='qvi',spacing=.05,age_cells=8)
            budget.after_batch(len(sequence))
            f=np.asarray(item['features']);z=np.asarray(item['logits'])
            require(f.dtype==np.float64 and f.shape==(len(sequence),8),'Feature shape/dtype')
            require(z.dtype==np.float64 and z.shape==(len(sequence),10),'Logit shape/dtype')
            require(np.isfinite(f).all() and np.isfinite(z).all(),'Nonfinite full forward')
            require(np.isfinite(item['maximum_mass_error']) and np.isfinite(item['minimum_probability']),
                    'Nonfinite physical diagnostics')
            features.append(f);logits.append(z)
            mass_error=max(mass_error,float(item['maximum_mass_error']))
            minimum_probability=min(minimum_probability,float(item['minimum_probability']))
        f=np.concatenate(features);z=np.concatenate(logits);labels=source[:,-1].astype(np.int64)
        output[split]=dict(features=f,logits=z,labels=labels,row_ids=indices.copy(),**scores(z,labels))
    require(budget.attempted-before==118,'Original split/batch count differs')
    require(mass_error<1e-11 and minimum_probability>=-2e-14,'Original physical law gate failed')
    timing=dict(wall_seconds=time.perf_counter()-wall,cpu_seconds=time.process_time()-cpu,
        original_oracle_batch_calls=118,examples=7494,maximum_mass_error=mass_error,
        minimum_probability=minimum_probability,batch_size=64,split_order=['fit','development'],
        cached_physical_features_used=False)
    return output,timing


def select_rows(baseline):
    fit,dev=baseline['fit'],baseline['development']
    features=np.concatenate((fit['features'],dev['features']))
    labels=np.r_[fit['labels'],dev['labels']];ids=np.r_[fit['row_ids'],dev['row_ids']]
    protected=np.flatnonzero(np.r_[fit['correct'],dev['correct']])
    wrong=np.flatnonzero(~fit['correct'])
    target=None if not len(wrong) else int(wrong[np.argmin(fit['row_ids'][wrong])])
    return dict(features=features,labels=labels,original_ids=ids,protected=protected,target=target,
        target_original_row_id=None if target is None else int(fit['row_ids'][target]))


def exact_head_predictions(features,parent_head):
    theta=np.asarray(parent_head,dtype=np.float64).reshape(9,10)
    qt=[[F(float(v)) for v in row] for row in theta];result=[]
    for feature in features:
        x=[F(float(v)) for v in feature]+[F(1)]
        z=[sum((x[j]*qt[j][k] for j in range(9)),F(0)) for k in range(10)]
        result.append(max(range(10),key=lambda k:z[k]))  # first exact maximum
    return np.asarray(result,dtype=np.int64)


def loss_change(delta):
    return dict(improved=int(np.sum(delta<0)),degraded=int(np.sum(delta>0)),
        unchanged=int(np.sum(delta==0)),mean_delta=float(delta.mean()),
        maximum_increase=float(delta.max()),maximum_decrease=float(delta.min()))


def machine_gate(baseline,candidate,selection):
    retained_labels=True;retained_ce=True;features_unchanged=True
    summaries={};label_count=0;ce_count=0;target=selection['target']
    for split in ('fit','development'):
        old,new=baseline[split],candidate[split];protected=old['correct']
        require(np.array_equal(old['labels'],new['labels']),'Candidate labels changed')
        require(np.array_equal(old['row_ids'],new['row_ids']),'Candidate order changed')
        labels=int(np.sum(new['prediction'][protected]!=old['prediction'][protected]))
        ce=int(np.sum(new['ce'][protected]>old['ce'][protected]))
        features=int(np.sum(new['features'].view(np.uint64)!=old['features'].view(np.uint64)))
        label_count+=labels;ce_count+=ce
        retained_labels &= labels==0;retained_ce &= ce==0;features_unchanged &= features==0
        summaries[split]=dict(metrics=metric_summary(new),protected_rows=int(protected.sum()),
            protected_label_changes=labels,protected_ce_increases=ce,changed_physical_feature_words=features,
            wrong_to_correct=int(np.sum(new['correct']&~old['correct'])),
            correct_to_wrong=int(np.sum(~new['correct']&old['correct'])),
            previous_wrong_remaining_wrong=int(np.sum(~new['correct']&~old['correct'])),
            ce_change_all=loss_change(new['ce']-old['ce']),
            brier_change_all=loss_change(new['brier']-old['brier']))
    corrected=bool(target is not None and candidate['fit']['correct'][target])
    passed=bool(features_unchanged and retained_labels and retained_ce and corrected)
    if passed:
        before=sum(int(baseline[s]['correct'].sum()) for s in baseline)
        after=sum(int(candidate[s]['correct'].sum()) for s in candidate)
        require(after>=before+1,'Protected-label and target gates inconsistent')
    return dict(passed=passed,physical_features_unchanged=bool(features_unchanged),
        protected_labels_retained=bool(retained_labels),protected_ce_nonincreasing=bool(retained_ce),
        protected_label_changes=label_count,protected_ce_increases=ce_count,
        target_correct=corrected,strict_machine_ce_epsilon=0.,splits=summaries,
        unprotected_loss_nonincrease_claim=False)
