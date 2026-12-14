"""Bounded pure arithmetic qualification. Never opens retained experiment data."""
import argparse,hashlib,json,os,time,traceback
from pathlib import Path
from fractions import Fraction as F
from certified_log import LogBounds,Unresolved
from ray_geometry import endpoint_action,certify,transition_counts
from policy_cells import enumerate_cells
from finite_objective import evaluate,contrast,objective
LEVELS=[(96,40),(160,64),(224,88)]
LIMITS=dict(log_series_terms=3000,endpoint_classifications=100,individual_events=8,
    policy_cells_and_points=19,world_law_DP_passes=8,DP_state_backups=24,DP_edge_terms=30)
def cost():return {k:0 for k in LIMITS}|{'unique_events':0}
def row(i,a,b,c,nt,old,new):return dict(index=i,a=F(a),b=F(b),c=F(c),nonterminal=nt,old=old,new=new)
def expect_unresolved(call):
    try:call()
    except Unresolved:return True
    raise AssertionError('expected explicit unresolved')
def reference_log(t,n=80):
    lo=2*sum((t**(2*k+1)/F(2*k+1) for k in range(n)),F(0))
    return lo,lo+2*t**(2*n+1)/(F(2*n+1)*(1-t*t))

def qualify():
    checks=[];costs=[]
    def check(name,condition):
        if not condition:raise AssertionError(name)
        checks.append(name)
    cc=cost();logs=LogBounds(96,40,cc,3000)
    check('log_one_exact',logs.log(1)==(F(0),F(0)))
    lo,hi=logs.log(2);rlo,rhi=reference_log(F(1,3))
    check('outward_log_two_contains_independent_deep_exact_series',lo<=rlo<=rhi<=hi)
    ilo,ihi=logs.log(F(1,2));check('inverse_sign_interval',ilo==-hi and ihi==-lo)
    l4,h4=logs.log(4);check('power_two_range_reduction',l4==2*lo and h4==2*hi)
    check('c_zero_three_way_tie_uses_STOP',endpoint_action(row(0,0,1,0,0,0,5),F(0),logs)==0)
    check('c_at_least_one_has_no_finite_terminal_crossing',endpoint_action(row(0,0,1,1,2,2,2),F(146),logs)==2)
    costs.append(cc)
    def geometry(rs,levels=LEVELS,limits=LIMITS):
        c=cost();costs.append(c);g,proof=certify(rs,levels,c,limits,transition_counts(rs));return g,proof
    rs=[row(0,-2,4,F(1,2),1,4,5)];g,pr=geometry(rs);cells=list(enumerate_cells(rs,g,19))
    check('two_threshold_terminal_flip_has_seven_regions',len(g)==2 and len(cells)==7)
    check('nonterminal_wins_both_exact_tie_singletons',[a[0] for r,a in cells if r['kind']=='event_point']==[1,1])
    rs0=[row(0,-1,2,0,0,4,5)];g,_=geometry(rs0);cells=list(enumerate_cells(rs0,g,19))
    check('zero_threshold_is_exact_rational_half',g[0]['lower']==g[0]['upper']==F(1,2))
    check('zero_threshold_singleton_STOP',[a[0] for r,a in cells if r['kind']=='event_point']==[0])
    rs2=[row(0,0,2,F(1,2),1,1,5),row(1,0,-2,F(1,2),2,2,4)]
    g,_=geometry(rs2);cells=list(enumerate_cells(rs2,g,19))
    check('identical_symbolic_opposite_direction_events_merge',len(g)==1 and len(g[0]['events'])==2)
    check('merged_boundary_retains_two_nonterminal_ties',[a for r,a in cells if r['kind']=='event_point']==[(1,2)])
    equivalent=[row(0,0,4,F(4,5),1,1,5),row(1,0,2,F(1,2),2,2,5)]
    check('unproved_log_algebraic_coincidence_is_unresolved',expect_unresolved(lambda:geometry(equivalent)))
    wrong=[row(0,0,2,F(1,2),1,4,5)]
    check('definite_ideal_machine_endpoint_mismatch_is_unresolved',expect_unresolved(lambda:geometry(wrong)))
    tiny=[row(0,F(11,10),0,F(1,2),1,1,1)]
    check('fixed_precision_exhaustion_is_unresolved',expect_unresolved(lambda:geometry(tiny,[(8,1)])))
    check('cell_budget_rejects_without_grid',expect_unresolved(lambda:list(enumerate_cells(rs2,g,4))))
    c=cost();c['log_series_terms']=1;limited=LogBounds(96,40,c,1)
    check('log_budget_stops_before_extra_term',expect_unresolved(lambda:limited.log(2)) and c['log_series_terms']==1)
    costs.append(c)
    legal=[[1],[4],[4]];actions=[1,4,4]
    def graph(x,y):return [[dict(reward=F(0),edges=[(F(1,2),1,F(0)),(F(1,2),2,F(0))])],
        [dict(reward=F(x),edges=[])],[dict(reward=F(y),edges=[])]]
    c=cost();one=evaluate(graph(1,-1),legal,actions,c,LIMITS);two=evaluate(graph(-1,1),legal,actions,c,LIMITS)
    check('fixed_law_mixture_not_statewise_rectangular_min',one[0]==two[0]==0 and (min(one[1],two[1])+min(one[2],two[2]))/2==-1)
    delta,report=contrast([F(1),F(-1),F(0)],[F(0)]*3)
    feasible,mean=objective([report]*4)
    check('positive_root_diagnostic_can_fail_all_state_retention',not feasible and mean==1 and delta==[1,-1,0])
    z,zero=contrast([F(0)]*3,[F(0)]*3);check('retained_endpoint_is_feasible',objective([zero]*4)==(True,F(0)))
    full=dict(LIMITS,world_law_DP_passes=c['world_law_DP_passes'])
    old=c['world_law_DP_passes'];check('DP_budget_stops_before_new_pass',expect_unresolved(lambda:evaluate(graph(1,-1),legal,actions,c,full)) and c['world_law_DP_passes']==old)
    costs.append(c)
    return dict(checks=checks,checks_passed=len(checks),fixture_costs=costs,
        retained_array_reads=0,retained_model_calls=0,LP_calls=0,native_calls=0,candidate_writes=0)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--output',type=Path,required=True);args=ap.parse_args()
    result=dict(schema='ideal-ray-pure-arithmetic-qualification-v1',status='failed');started=time.monotonic()
    try:result.update(qualify(),status='passed')
    except BaseException as e:result.update(error_type=type(e).__name__,error=str(e),traceback=traceback.format_exc())
    result['wall_seconds']=time.monotonic()-started
    root=Path(__file__).resolve().parent
    result['source_sha256']={n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in
        ('certified_log.py','ray_geometry.py','policy_cells.py','finite_objective.py','qualify_toy.py')}
    with args.output.open('x') as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    fd=os.open(args.output.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['status']=='passed' else 2

if __name__=='__main__':raise SystemExit(main())
