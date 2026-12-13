"""Recheck all development bounds and derive the sharp two-scenario dual bound."""
from fractions import Fraction as F
from pathlib import Path
import json

root=Path(__file__).resolve().parent
data=json.loads((root/'bounds.json').read_bytes())
n=data['episodes']
assert n==105 and data['holdout_measurements']==0 and data['swaps']==8
rows=data['pairs']
scale=(1<<32)*n
def exact(row,mode,i):
    return F(row[mode]['upper_sum_q32'][i],scale)
for row in rows:
    for m in ('raw','v8'):
        q=row[m]
        assert len(q['upper_sum_q32'])==len(q['lower_sum_q32'])==len(q['unknown'])==12
        for l,u,k in zip(q['lower_sum_q32'],q['upper_sum_q32'],q['unknown']):
            assert -4*scale<=l<=u<=4*scale and k>=0
            assert u-l<=8*(1<<32)*min(k,n)
    opt=[min(row['raw']['upper_sum_q32'][i],row['v8']['upper_sum_q32'][i])//n for i in range(12)]
    assert min(opt)/(1<<32)==row['min_upper'] and max(opt)/(1<<32)==row['max_upper']
    assert opt.index(min(opt))==row['worst_upper_index'] and sum(x<=0 for x in opt)==row['nonpositive_upper_count']
    assert exact(row,'raw',3)<0 and exact(row,'raw',7)<0
# At each proposal use the unfloored bound for a relaxation of the reported Q32 averages.
a=[exact(row,'raw',3)for row in rows]
b=[exact(row,'v8',7)for row in rows]
# Fixed decision distribution p over the original and four discrete policies.
# Choose a stress distribution q on {raw 1, v8 250} ms so policies 3 and 4 tie.
q=(b[4]-b[3])/(a[3]-b[3]-a[4]+b[4])
p=(b[4]-a[4])/(a[3]-a[4]-b[3]+b[4])
assert 0<q<1 and 0<p<1
dual=[q*x+(1-q)*y for x,y in zip(a,b)]
upper=max(dual)
assert upper==dual[3]==dual[4]<0
assert p*a[3]+(1-p)*a[4]==p*b[3]+(1-p)*b[4]==upper
# Verify the solution remains sharp after including the other 22 readout/scenario cells.
primal=[p*exact(rows[3],m,i)+(1-p)*exact(rows[4],m,i)for m in ('raw','v8')for i in range(12)]
assert min(primal)==upper
print(json.dumps(dict(
    interpretation='upper relaxation with unknown cash always most favorable',
    all_discrete_policies_including_source_negative_raw_with_0_5bp_1ms_and_250ms=True,
    worst_case_deterministic_best_upper=max(row['min_upper'] for row in rows),
    minimax_unfloored_upper_exact=str(upper),
    minimax_unfloored_upper=float(upper),
    dual_raw_1ms=str(q),dual_v8_250ms=str(1-q),
    primal_optimistic_weight_at_0_129=str(p),primal_optimistic_weight_at_0_4128=str(1-p),
    dual_support=[3,19],dual_individual_values=[float(x)for x in dual],
    check_all_24=True,
    lower_limit_one_sided_exact_day_sign_p_3_nonzero_days=2**-3
),indent=2))
