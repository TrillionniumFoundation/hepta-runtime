"""Pure source, tiny rational graph and mocked-forward qualification."""
from pathlib import Path
from fractions import Fraction as F
import ast,copy,datetime,gzip,hashlib,json,struct,tempfile
import numpy as np
import finite_value as val
import edit_words as edit
import forward_arms as fw
from common import canonical,sha,write

HERE=Path(__file__).resolve().parent

def main():
    checks=[]
    def check(name,condition):
        if not condition:raise AssertionError(name)
        checks.append(dict(name=name,passed=True))
    def rejects(name,callback):
        try:callback()
        except ValueError:checks.append(dict(name=name,passed=True))
        else:raise AssertionError(name)
    names=sorted(p.name for p in HERE.glob("*.py"))
    for name in names:ast.parse((HERE/name).read_text(),filename=name)
    check("all_source_AST_parse",len(names)==12)
    w=dict(states=[dict(tick=0,charges=.1),dict(tick=1,charges=1.),dict(tick=1,charges=.2)],
           masks=np.asarray([[True,True,False,False,True,True],
                             [True,False,False,False,True,True],
                             [True,False,False,False,True,True]],dtype=bool))
    tr=np.asarray([[0,0,0,0,-.2,.2],[0,0,0,0,-1,1],[0,0,0,0,-.4,.4]],dtype="<f8")
    edge=[[[ (.25,1,1.-.1),(.5,2,.2-.1)],[],[]],[[],[],[]],[[],[],[]]]
    w["raw"]={"learned":dict(terminal_rewards=tr,edges=edge,posterior=np.asarray([.6,1.,.7]))}
    acts={"A":np.asarray([0,5,5]),"Q26":np.asarray([1,5,5]),
          "B35":np.asarray([5,5,4]),"Q26_B35":np.asarray([1,5,4])}
    scores={a:np.asarray([[0,0,0,0,-.2,.2],[0,0,0,0,-1,1],[0,0,0,0,-.4,.4]],dtype="<f8") for a in acts}
    def toy_float_dp(order,actions,terminal,edges):
        result=np.zeros(len(actions),dtype=np.float64)
        for i in reversed(order):
            a=int(actions[i])
            if a in (0,4,5):result[i]=terminal[i,a]
            else:
                total=0.
                for p,j,fee in edges[i][a-1]:
                    if p:total+=p*(float(result[j])-fee)
                result[i]=total
        return result
    progress={k:0 for k in ("exact_normalized_value_world_passes","exact_raw_words_value_world_passes",
                           "original_binary64_DP_world_passes","exact_normalized_root_occupancy_world_passes")}
    public,private=val.compare(w,"learned",acts,scores,toy_float_dp,progress)
    check("four_arms_each_get_all_three_value_forms_and_occupancy",set(progress.values())=={4})
    vn=F(public["arms"]["Q26"]["normalized_value"]["root_exact"])
    vr=F(public["arms"]["Q26"]["literal_raw_word_value"]["root_exact"])
    check("raw_probability_words_kept_separate_from_normalized_law",vr==F(3,4)*vn and vr!=vn)
    check("nonzero_subtraction_eta_not_erased",public["graph_validation"]["fee_roundoff_eta_nonzero"]>0)
    check("candidate_occupancy_exact_performance_difference_all_arms",
          all(a["occupancy"]["performance_difference_identity_exact"] for a in public["arms"].values()))
    check("exact_probability_and_charge_telescoping_all_arms",
          all(a["occupancy"]["terminal_mass_exact"]=="1" and a["occupancy"]["charge_telescoping_identity_exact"]
              for a in public["arms"].values()))
    vv=private["values"]["normalized"]
    wanted=F(vv["Q26_B35"][0])-F(vv["Q26"][0])-F(vv["B35"][0])+F(vv["A"][0])
    check("four_arm_interaction_not_sum_of_main_effects",
          F(public["interaction"]["normalized"]["root_exact"])==wanted and wanted!=0)
    check("calibration_bins_partition_states_including_one",
          all(sum(x["states"] for x in a["calibration"]["bins"])==3 for a in public["arms"].values()))
    bad=copy.deepcopy(w);bad["raw"]["learned"]["edges"][0][0][0]=(.25,0,.9)
    rejects("nonforward_edge_rejected",lambda:val.validate_graph(bad,"learned"))
    check("first_index_tie_rule_and_mask",int(np.argmax(np.where([True]*6,[1.]*6,-np.inf)))==0
          and int(np.argmax(np.where([False,True,True,False,False,False],[1.]*6,-np.inf)))==1)
    # This is a synthetic dictionary, not any checkpoint or original Policy.
    parent={"schema":"synthetic-word-fixture","network":{"w2":[[0.]*48 for _ in range(4)],"b2":[0.]*4},
            "untouched":{"words":[-0.0,1.0,1/3],"metadata":"fixture"}}
    beta=[i/64 for i in range(49)];beta[0]=-0.0;beta[1]=1/3
    prog=dict(new_checkpoint_write_attempts=0,new_checkpoint_writes_completed=0)
    with tempfile.TemporaryDirectory(prefix="four_arm_words_") as directory:
        loaded,receipt=edit.substitute(parent,tuple(beta),Path(directory)/"synthetic.json.gz",prog)
        check("synthetic_physical_B_mapping_and_json_roundtrip",
              edit.head_words(loaded)[3].tobytes()==struct.pack("<49d",*beta))
        check("synthetic_outside_B_and_signed_zero_preserved",
              loaded["untouched"]==parent["untouched"] and receipt["outside_B_canonical_content_unchanged"]
              and struct.pack("<d",loaded["network"]["w2"][3][0])==struct.pack("<d",-0.0)
              and parent["network"]["w2"][3]==[0.]*48)
    mock_totals=dict(predict=0,hidden=0,constructors=0)
    class MockPolicy:
        def __init__(self,model):
            mock_totals["constructors"]+=1
            self.model=model
            self.network={"w1":np.zeros((48,85)),"b1":np.zeros(48)}
        def predict(self,public,state):
            mock_totals["predict"]+=1
            prob=self.model.get("prob",.75)
            qs=[0.,*self.model["Q"],1-2*prob,2*prob-1]
            if self.model.get("corrupt_Q",False):qs[1]+=.25
            return dict(q=qs,belief=prob,logit=.25,mass=[0.]*33,bank=[0.]*9)
    def world_fixture():
        return dict(public={"id":"synthetic"},states=[{"tick":0},{"tick":1}],
            masks=np.ones((2,6),dtype=bool),H=np.asarray([[0.]*48+[1.],[0.]*48+[1.]],dtype="<f8"),
            scores={"A":np.asarray([[0,.01,.02,.03,-.1,.1]]*2,dtype="<f8"),
                    "Q26":np.asarray([[0,.04,.05,.06,-.1,.1]]*2,dtype="<f8")},
            independent_labels=[1,1],B35_exact_logit=[F(1,4),F(1,4)])
    models={"B35":{"Q":[.01,.02,.03]},"Q26_B35":{"Q":[.04,.05,.06]}}
    def fresh_progress():
        return {k:0 for k in ("candidate_predict_calls_started","candidate_predict_calls_completed",
            "hidden_audit_calls_started","hidden_audit_calls_completed",
            "policy_constructor_attempts","policy_constructors_completed")}
    p=fresh_progress();partial=[]
    outputs,report=fw.run(models,[world_fixture()],MockPolicy,lambda public,state:[0.]*43,{},p,partial)
    mock_totals["hidden"]+=p["hidden_audit_calls_completed"]
    check("mock_complete_forward_trace_and_no_extra_represent",
          p["candidate_predict_calls_completed"]==4 and p["hidden_audit_calls_completed"]==4
          and len(partial)==4 and report["extra_represent_calls"]==0
          and all(x["hidden_audit"] is not None for x in partial))
    for case in ("changed_H","changed_Q","wrong_terminal_direction","cross_arm_B_mismatch"):
        ww=world_fixture();mm=copy.deepcopy(models);pp=fresh_progress();saved=[]
        if case=="changed_H":ww["H"][0,0]=1.
        elif case=="changed_Q":mm["B35"]["corrupt_Q"]=True
        elif case=="wrong_terminal_direction":mm["B35"]["prob"]=.25
        else:mm["Q26_B35"]["prob"]=.7
        rejects("mock_"+case+"_rejected",lambda:fw.run(mm,[ww],MockPolicy,lambda public,state:[0.]*43,{},pp,saved))
        mock_totals["hidden"]+=pp["hidden_audit_calls_completed"]
        check("mock_"+case+"_retains_started_completed_and_partial",
              pp["candidate_predict_calls_started"]>=pp["candidate_predict_calls_completed"]>=1
              and len(saved)==pp["candidate_predict_calls_completed"])
    # Source control checks exercise declarations without starting any process.
    launch=(HERE/"host_launcher.py").read_text()
    check("launcher_preserves_conservative_unknown_forward_budget",
          launch.index("child_start_attempted=True")<launch.index("child=subprocess.Popen(")
          and "2008 if child_start_attempted else 0" in launch
          and "MEASUREMENT_COUNTERS.json" in launch)
    check("runner_requires_frozen_protocol_before_output_creation",
          (HERE/"run_four_arm.py").read_text().index('p["stage"]!="frozen"')<
          (HERE/"run_four_arm.py").read_text().index('args.output.mkdir'))
    sources={name:sha((HERE/name).read_bytes()) for name in names}
    receipt=dict(schema="four-arm-pure-control-and-arithmetic-qualification-v1",status="passed",
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),check_count=len(checks),checks=checks,
        source_sha256=sources,source_files=len(names),synthetic_graph_states=3,synthetic_graph_laws=1,
        synthetic_graph_arms=4,synthetic_word_vector_extent=49,
        synthetic_private_checkpoint_writes=prog["new_checkpoint_writes_completed"],
        mock_policy_predict_calls=mock_totals["predict"],
        mock_hidden_layer_audits=mock_totals["hidden"],
        mock_policy_constructors=mock_totals["constructors"],
        original_policy_or_checkpoint_forward_calls=0,actual_checkpoint_reads=0,
        actual_snapshot_or_graph_reads=0,actual_LP_calls=0,actual_native_calls=0,
        actual_scientific_attempt_or_context_created=False,
        subprocesses_started=0,new_installations=0,
        numpy=np.__version__,python=__import__("sys").version,
        coverage="AST; three-node exact arithmetic; synthetic word mapping; mocked forward control. No original model, real data, solver or launcher executed.")
    write(HERE/"QUALIFICATION.json",receipt)
    print(canonical(dict(status="passed",checks=len(checks),actual_scientific_calls=0,
        qualification_sha256=sha((HERE/"QUALIFICATION.json").read_bytes()))),flush=True)

if __name__=="__main__":main()
