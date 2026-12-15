"""Predeclared tiny control qualifications; no retained graph/model/data reads."""
import copy
import itertools
from graph_core import solve_boolean_game, quotient_nodes, successor_record
from observation_contract import project_current_state, ObservationContractError

YES="YES_GUARANTEE_ENLARGED_SUPPORT"
NO="NO_GUARANTEE_SHARED_POSITIVE"
UNKNOWN="UNRESOLVED_SUPPORT"

def node(tick,terminal=None,arcs=None):
    return {"tick":tick,"terminal":terminal,"arcs":arcs or {},"original":(0,0)}
def arc(all_children,shared=None):
    return {"all":tuple(all_children),"shared":tuple(all_children if shared is None else shared)}
def brute_guarantee(nodes,start):
    """Enumerate deterministic policies and their complete possible path trees."""
    names=tuple(nodes)
    choices=[]
    for k in names:
        v=nodes[k]
        options=list(v["arcs"])
        if v["terminal"] is not None:
            options.append(v["terminal"])
        choices.append(options or [-1])
    tried=0
    for selected in itertools.product(*choices):
        tried+=1
        if tried>128:
            raise AssertionError("Fixed tiny-policy enumeration bound")
        policy=dict(zip(names,selected,strict=True))
        stack=[start];ok=True;visits=0
        while stack:
            current=stack.pop();visits+=1
            if visits>128:raise AssertionError("Tiny trajectory bound")
            v=nodes[current];a=policy[current]
            if a in (4,5):
                if a!=v["terminal"]:ok=False;break
            elif a in v["arcs"]:
                children=v["arcs"][a]["all"]
                if not children:ok=False;break
                stack.extend(children)
            else:
                ok=False;break
        if ok:return True,tried
    return False,tried

def qualify():
    rows=[];enumerated=0;synthetic_nodes=0
    def observe(name,passed,**extra):
        rows.append({"name":name,"passed":bool(passed),**extra})
        if not passed:raise AssertionError(name)
    games=[
      ("deadline_common",{"r":node(6,5)},YES),
      ("deadline_opposite",{"r":node(6)},NO),
      ("both_branches_common",{"r":node(5,arcs={2:arc(("a","b"))}),"a":node(6,4),"b":node(6,5)},YES),
      ("one_shared_bad_branch",{"r":node(5,arcs={2:arc(("a","b"))}),"a":node(6,4),"b":node(6)},NO),
      ("read_wins_wait_loses",{"r":node(5,arcs={1:arc(("a",)),2:arc(("b",))}),
         "a":node(6),"b":node(6,5)},YES),
      ("ambiguous_zero_not_impossible",{"r":node(5,arcs={2:arc(("a","b"),("a",))}),
         "a":node(6,4),"b":node(6)},UNKNOWN),
      ("shared_bad_nonshared_good",{"r":node(5,arcs={2:arc(("a","b"),("b",))}),
         "a":node(6,4),"b":node(6)},NO),
      ("two_stage_observation_policy",{"r":node(4,arcs={2:arc(("m",))}),
         "m":node(5,arcs={1:arc(("a","b"))}),"a":node(6,4),"b":node(6,5)},YES),
      ("first_legal_winning_action",{"r":node(5,arcs={1:arc(("a",)),2:arc(("a",))}),
         "a":node(6,4)},YES),
      ("immediate_common_terminal",{"r":node(5,4,{1:arc(("a",))}),"a":node(6)},YES)
    ]
    for name,nodes,expected in games:
        synthetic_nodes+=len(nodes)
        got=solve_boolean_game(nodes)
        brute,count=brute_guarantee(nodes,"r");enumerated+=count
        observed=got["r"]["status"]
        observe(name,observed==expected and (observed!=YES or brute) and (observed!=NO or not brute),
                expected=expected,observed=observed,brute_enlarged_guarantee=brute)
        if name=="first_legal_winning_action":
            if got["r"]["action"]!=1:raise AssertionError("Action tie must choose WAIT")
        if name=="read_wins_wait_loses":
            if got["r"]["action"]!=2:raise AssertionError("Winning READ action")
        if name=="two_stage_observation_policy":
            if got["r"]["max_steps"]!=2:raise AssertionError("Finite deadline witness")
        if name=="immediate_common_terminal":
            if got["r"]["action"]!=4:raise AssertionError("Immediate strict terminal first")
    for name,nodes in (
       ("reject_back_edge",{"r":node(5,arcs={1:arc(("r",))})}),
       ("reject_empty_action",{"r":node(5,arcs={1:arc(())})})):
        rejected=False
        try:solve_boolean_game(nodes)
        except ValueError:rejected=True
        observe(name,rejected)
    p={"schema":"joint-current-at-due-fixed-deadline-v1","id":"toy",
       "deadline":6,"initial_budget":3,"target_tick":6,"duration":[1.0]*6,
       "drive":[0]*6,"reliability":[.9,.6,.7,.8,.9,.6],
       "read_price":[.125]*6,"read_delay":[2,1,1,1,1,1],
       "packets":["toy"+str(i) for i in range(6)],"packet_sha256":["0"*64]*6,
       "prior_distance":.375,"latency_price":.125,"repair_price":.25,"failure_probability":.1}
    s={"tick":0,"budget":3,"pending":None,"broken":False,"last_symbol":0,
       "last_reliability":.5,"history":[],"elapsed":0.,"charges":0.,
       "terminal":False,"submitted":None}
    pending=successor_record(p,s,2,"none")
    completed=successor_record(p,pending,1,"0")
    view=project_current_state(p,completed)
    observe("due_time_not_source_time",view.signed_observation_by_due_tick==(0,-1,0,0,0,0)
       and view.successful_history[0].observation_tick==2)
    early=copy.deepcopy(completed);early["history"][0]["observation_tick"]=1
    rejected=False
    try:project_current_state(p,early)
    except ObservationContractError:rejected=True
    observe("reject_early_completion",rejected)
    wrong=copy.deepcopy(completed);wrong["history"][0]["reliability"]=p["reliability"][0]
    wrong["last_reliability"]=p["reliability"][0]
    rejected=False
    try:project_current_state(p,wrong)
    except ObservationContractError:rejected=True
    observe("reject_source_tick_reliability",rejected)
    failed=successor_record(p,completed,2,"failure")
    repaired=successor_record(p,failed,3,"none")
    rv=project_current_state(p,repaired)
    observe("repair_is_decoder_only",not rv.broken and repaired["history"]==completed["history"]
       and rv.physical_reset_telemetry=="UNAVAILABLE_IN_BOUND_SCHEMA")
    first={"key":"same","tick":6,"terminal":4,"labels":{"learned":-1,"independent":-1},
           "arcs":{},"original":(0,0)}
    other=copy.deepcopy(first);other["terminal"]=5;other["labels"]={"learned":1,"independent":1}
    other["original"]=(1,0)
    rejected=False
    try:quotient_nodes([first,other])
    except ValueError:rejected=True
    observe("reject_observable_quotient_target_collision",rejected)
    if len(rows)!=17:raise AssertionError("Fixed qualification count")
    return {"schema":"observable-graph-tiny-qualification-v1","checks":rows,"passed":True,
        "check_count":17,"toy_game_cases":10,"toy_game_nodes":synthetic_nodes,
        "brute_policy_enumerations":enumerated,"retained_graph_reads":0,"model_calls":0,"solver_calls":0}
