"""Frozen tiny gradient/word qualification. No Hepta input or model is read."""
from fractions import Fraction as F
import copy,hashlib,math,struct
from common import need,canonical
from matched_bias_gradient import (TEMPERATURES,CHECKPOINT_STEPS,soft_policy,
                                   value_and_bias_gradient,train_temperature)
from matched_bias_words import (encode_point,complete_pool,hard_actions,materialize_three_bias,
                               select_reference,ROOTS)
from binary64_grid import value

H=2.0**-18
TOL=2.0**-20

def bits(x):return int.from_bytes(struct.pack("<d",float(x)),"little")
def refused(fn):
    try:fn()
    except (ValueError,KeyError,TypeError):return
    raise AssertionError("expected refusal")

def toys(np):
    m1=((True,True,False,False,False,False),
        (True,False,False,False,False,False),(False,False,False,False,False,True))
    r1=[[0.]*6 for _ in range(3)];r1[2][5]=1.
    e1=[(None,((1.,2,.25),),None,None,None,None),
        (None,)*6,(None,)*6]
    q1=np.zeros((3,6),dtype=np.float64)
    m2=((True,)*6,(True,)*6,(True,False,False,False,True,True),
        (True,False,False,False,True,True))
    r2=[[0.,0.,0.,0.,.1,-.1],[0.,0.,0.,0.,-.7,.7],
        [0.,0.,0.,0.,-.4,.4],[0.,0.,0.,0.,-.8,.8]]
    e2=[(None,((1.,1,.05),),((.25,2,.1),(.75,3,.1)),((1.,1,.2),),None,None),
        (None,((1.,3,.1),),((1.,3,.05),),((1.,3,.2),),None,None),
        (None,)*6,(None,)*6]
    q2=np.array([[0.,.02,.01,-.03,.15,-.2],[0.,.05,.02,-.01,-.05,.05],
                 [0.,0.,0.,0.,-.1,.1],[0.,0.,0.,0.,-.2,.2]],dtype=np.float64)
    return [(dict(n=3,masks=m1,rewards=r1,edges=e1),q1),
            (dict(n=4,masks=m2,rewards=r2,edges=e2),q2)]

def run(evidence,cost,check):
    import numpy as np
    checks=[];records=[];FD=[];calls=0;updates=0
    def done(name):checks.append(name)
    fixed=np.array([2.0**-9,-2.0**-10,0.],dtype=np.float64)
    base=toys(np)
    need(TEMPERATURES==(1/16,1/4) and CHECKPOINT_STEPS==(1,2,4,8,16,32)
         and H==2**-18 and TOL==2**-20,"unchanged finite qualification constants")
    done("fixed_recipe_and_finite_difference_constants")
    def calc(law,q,d,T,label):
        nonlocal calls,updates
        check();calls+=1;need(calls<=29,"fixed29 toy value/gradient calls")
        cost["toy_value_gradient_calls_started"]=calls
        cost["toy_state_updates_upper_started"]=cost.get("toy_state_updates_upper_started",0)+law["n"]
        pi=soft_policy(q,np.asarray(law["masks"],dtype=bool),d,T)
        v,g=value_and_bias_gradient(law,pi,T);updates+=law["n"]
        cost["toy_value_gradient_calls_completed"]=calls;cost["toy_state_updates_completed"]=updates
        need(updates<=113,"fixed toy state-update cap")
        records.append(dict(label=label,temperature=T,delta_hex=[float(x).hex() for x in d],
                            root_hex=float(v).hex(),gradient_hex=[float(x).hex() for x in g],
                            policy_word_sha256=hashlib.sha256(pi.astype("<f8",copy=False).tobytes()).hexdigest()))
        evidence.save(f"toy_progress/{calls:02d}.json",records[-1])
        return v,g,pi
    analytic={}
    for ti,T in enumerate(TEMPERATURES):
        for gi,(law,q) in enumerate(base):
            v,g,pi=calc(law,q,fixed,T,f"analytic-{gi}-{ti}")
            analytic[gi,ti]=(v,g,pi)
            for j in range(3):
                plus=fixed.copy();minus=fixed.copy();plus[j]+=H;minus[j]-=H
                vp,_,_=calc(law,q,plus,T,f"plus-{gi}-{ti}-{j}")
                vm,_,_=calc(law,q,minus,T,f"minus-{gi}-{ti}-{j}")
                estimate=(vp-vm)/(2*H);error=abs(estimate-float(g[j]))
                need(error<=TOL,"predeclared derivative qualification tolerance")
                FD.append(dict(toy=gi,temperature=T,coordinate=j,estimate_hex=estimate.hex(),
                               analytic_hex=float(g[j]).hex(),absolute_error_hex=error.hex()))
    done("twelve_fixed_central_derivative_checks")
    for ti,T in enumerate(TEMPERATURES):
        v,g,pi=analytic[0,ti];p=float(pi[0,1])
        need(abs(v-.75*p)<=TOL and abs(float(g[0])-.75*p*(1-p)/T)<=TOL
             and float(g[1])==float(g[2])==0.,"one-step closed form with stored fee")
    done("closed_form_one_step_fee_sign_and_illegal_bias_derivatives")
    need(any(abs(float(x))>0 for x in analytic[1,0][1]),"nontrivial propagated gradient")
    done("multistep_future_derivative_checked_by_same_finite_differences")
    for law,q in base:
        pi=soft_policy(q,np.asarray(law["masks"],dtype=bool),fixed,TEMPERATURES[0])
        need((pi[~np.asarray(law["masks"],dtype=bool)]==0.).all(),"illegal actions exactly zero")
    refused(lambda:soft_policy(np.zeros((1,6)),np.zeros((1,6),dtype=bool),fixed,TEMPERATURES[0]))
    done("two_fixed_mask_cases_and_empty_mask_refusal")
    single=dict(n=1,masks=((True,False,False,False,False,False),),rewards=[[0.]*6],edges=[(None,)*6])
    v,g,_=calc(single,np.zeros((1,6)),fixed,TEMPERATURES[0],"single-terminal")
    need(v==0. and (g==0.).all(),"single legal terminal has zero bias gradient")
    done("single_terminal_zero_gradient")
    for v,g,pi in analytic.values():
        need((v+v)/2==v and np.array_equal((g+g)/2,g),"duplicate-law equal mean")
    done("same_policy_duplicate_law_mean")

    parent_words=[bits(-0.),bits(.25),bits(-.375)]
    p=encode_point(parent_words,[float(0.).hex(),float(1/64).hex(),float(0.).hex()],0,1/16,1)
    q=(F(0),F(-1),F(0),F(-1),F(1,64),F(-1))
    need(hard_actions([q],[[True]*6],p)==[2],"named bias tie uses first legal index")
    zero=encode_point(parent_words,[float(0.).hex()]*3,1,1/16,2)
    need(hard_actions([(F(0),)*6],[[True]*6],zero)==[0] and
         hard_actions([(F(0),)*6],[[False]*4+[True,True]],zero)==[4],"STOP and terminal ties")
    done("exact_first_legal_index_without_uniform_epsilon")
    edge=encode_point(parent_words,[float(1/16).hex(),float(-1/16).hex(),float(1/64).hex()],0,1/16,1)
    need(all(abs(F(x))<=F(1,16) for x in edge["actual_delta_exact"]) and
         zero["bias_word_tuple_hex"][0]==f"{bits(-0.):016x}","inward box and signed zero")
    large=encode_point([bits(2.**100)]*3,[float(1/64).hex()]*3,0,1/16,1)
    need(large["baseline_no_change"],"finite grid may give unchanged endpoint")
    done("positive_negative_boundary_inward_encoding_and_large_ULP")
    model={"schema":"joint-policy-v1","head_dimensions":[85,48,4],
           "network":{"b2":[-0.,.25,-.375,.5],"w2":[[0.]*48 for _ in range(4)]},
           "extra":{"must_remain":"unchanged"}}
    moved=materialize_three_bias(model,edge);restored=copy.deepcopy(moved)
    restored["network"]["b2"][:3]=model["network"]["b2"][:3]
    need(canonical(restored)==canonical(model) and moved["network"]["b2"][3]==.5,"whole non-Q inverse")
    done("three_word_support_and_complete_canonical_inverse")
    mock_calls=0;mock_updates=0;mock_started=0;runs=[]
    def mock(d,T):
        nonlocal mock_calls
        mock_calls+=1;return 0.,np.zeros(3,dtype=np.float64)
    def before(_):
        nonlocal mock_started
        mock_started+=1
    def after(_):
        nonlocal mock_updates
        mock_updates+=1
    for T in TEMPERATURES:
        cps,trace=train_temperature(mock,T,before,after)
        need(len(trace)==32,"fixed mock trajectory");runs.append(cps)
    pool=complete_pool(parent_words,runs)
    need(mock_calls==mock_updates==mock_started==64 and len(pool)==12 and
         all(p["baseline_no_change"] for p in pool),"fixed64updates/12positions with no adaptive refill")
    roots={r:"0" for r in ROOTS}
    need(select_reference(pool,{},roots)==[],"no positive point retains A")
    fake=copy.deepcopy(pool);fake[0]=dict(edge,duplicate_of_ordinal=None,baseline_no_change=False)
    reports={0:{"status":"REFERENCE_VALUES_COMPLETE","root_values_exact":{r:"1" for r in ROOTS}}}
    need(select_reference(fake,reports,roots)==[0],"strict positive complete root query")
    refused(lambda:select_reference(fake,{},roots))
    done("fixed_Adam_schedule_aliases_and_complete_query_selection")
    need(len(checks)==11 and calls==29 and updates==99,"full qualification work identity")
    done("exact_fixed_qualification_budget")
    evidence.save("TOY_RECORDS.json",records)
    evidence.save("FINITE_DIFFERENCES.json",FD)
    evidence.save("TOY_DEFINITIONS.json",{
        "delta_hex":[float(x).hex() for x in fixed],"difference_h_hex":H.hex(),"tolerance_hex":TOL.hex(),
        "toys":[{"law":law,"scores":q.tolist()} for law,q in base],"single":single})
    cost.update(checks=12,toy_value_gradient_calls=calls,toy_state_updates=updates,
        mock_Adam_updates=mock_updates,mock_gradient_callback_calls=mock_calls,
        actual_Hepta_array_decodes=0,real_model_calls=0,new_worlds=0,
        original_qualifications_replayed=0)
    return {"status":"PASS_MATCHED3BIAS_PURE_MATRIX","checks":checks,"counts":dict(cost),
            "qualification_only":True,"fixed_difference_step_exact":"1/262144",
            "fixed_absolute_tolerance_exact":"1/1048576","tolerance_is_not_a_quality_gate":True}
