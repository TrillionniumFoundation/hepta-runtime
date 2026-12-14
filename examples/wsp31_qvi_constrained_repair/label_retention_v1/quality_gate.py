"""One candidate, layered fixed gates; never chooses or repairs parameters."""
import numpy as np
from full_forward import machine_gate as original_machine_gate
from full_forward import ForwardBudget,require

PARENTS=('trained_raw','trained_anchored_folded')


class CandidateBudget(ForwardBudget):
    def __init__(self):super().__init__(236)
    def begin(self,parent,phase):
        require(parent in PARENTS and phase=='candidate','Only two declared candidate forwards allowed')
        require(len(self.evaluations)<2,'Candidate forward budget exhausted')
        super().begin(parent,phase)
    def before_batch(self,n):
        require(self.examples_attempted+n<=14988,'Candidate example budget exhausted')
        super().before_batch(n)


def machine_gate(baseline,candidate,selection):
    out=original_machine_gate(baseline,candidate,selection)
    old_pass=bool(out['passed']);means_pass=True;secondary=True;count_pass=True
    for split in ('fit','development'):
        old,new=baseline[split],candidate[split];r=old['correct']
        require(all(np.isfinite(x[k]).all() for x in (old,new) for k in ('ce','brier')),
                'Nonfinite baseline/candidate losses')
        ce=bool(new['ce'].mean()<=old['ce'].mean())
        brier=bool(new['brier'].mean()<=old['brier'].mean())
        row_brier=int(np.sum(new['brier'][r]>old['brier'][r]))
        minimum=int(old['correct'].sum())+(1 if split=='fit' else 0)
        retained_count=int(new['correct'].sum())>=minimum
        means_pass &= ce and brier;secondary &= row_brier==0;count_pass &= retained_count
        out['splits'][split].update(mean_ce_nonincreasing=ce,mean_brier_nonincreasing=brier,
            protected_brier_increases=row_brier,correct_count_lower_bound=minimum,
            correct_count_gate=bool(retained_count))
    primary=bool(old_pass and means_pass and count_pass)
    out.update(old_gates_pass=old_pass,split_mean_ce_brier_pass=bool(means_pass),
        primary_pass=primary,protected_per_row_brier_secondary_pass=bool(secondary),
        strict_new_gates_pass=bool(primary and secondary),passed=primary,
        gate_epsilon=0.,same_candidate_all_gate_layers=True,
        new_primary_gates='Fit/dev mean CE and Brier nonincrease',
        new_secondary_gate='R per-row Brier nonincrease; not a selection or retry rule')
    return out
