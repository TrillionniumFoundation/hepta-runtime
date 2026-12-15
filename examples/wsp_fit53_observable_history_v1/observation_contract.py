"""Draft read-only fit53 observation interface. No model, oracle, file I/O or reset inference.

This module is not installed. It projects the existing current-at-due schema
and audits an already completed Owner receipt. It never calls Owner.step.
"""
from dataclasses import dataclass
import math
import struct

class ObservationContractError(ValueError):
    pass

PUBLIC_KEYS=frozenset(("schema","id","deadline","initial_budget","target_tick",
    "duration","drive","reliability","read_price","read_delay","packets","packet_sha256",
    "prior_distance","latency_price","repair_price","failure_probability"))
STATE_KEYS=frozenset(("tick","budget","pending","broken","last_symbol","last_reliability",
    "history","elapsed","charges","terminal","submitted"))
HISTORY_KEYS=frozenset(("source_tick","observation_tick","observation","reliability"))
PENDING_KEYS=frozenset(("source_tick","due_tick"))
ACTIONS=("STOP","WAIT","READ","REPAIR","SUBMIT_0","SUBMIT_1")

def require(ok,why):
    if not ok:
        raise ObservationContractError(why)

def integer(value,low,high,name):
    require(type(value) is int and low<=value<=high,name)
    return value

def finite(value,name,low=None,high=None):
    require(type(value) in (int,float) and math.isfinite(value),name)
    value=float(value)
    require((low is None or value>=low) and (high is None or value<=high),name)
    return value

def word(value):
    return struct.pack("<d",float(value)).hex()

@dataclass(frozen=True)
class SuccessfulObservation:
    source_tick:int
    observation_tick:int
    observation:int
    reliability_word:str

@dataclass(frozen=True)
class ObservableView:
    tick:int
    budget:int
    broken:bool
    pending_source_tick:int|None
    pending_due_tick:int|None
    elapsed_word:str
    charges_word:str
    successful_history:tuple
    signed_observation_by_due_tick:tuple
    observed_presence_mask:int
    observed_positive_mask:int
    public_schedule:tuple
    physical_reset_telemetry:str="UNAVAILABLE_IN_BOUND_SCHEMA"
    barrier_history_telemetry:str="UNAVAILABLE_IN_BOUND_SCHEMA"
    oracle_law_identity_present:bool=False

def project_current_state(public,state):
    """A deterministic function of existing admissible inputs, shared by both laws.

    The six signed coordinates are a sidecar only: they are not appended to w1
    or installed as a new head. Observation 0 maps to -1, observation 1 to +1,
    and unavailable-at-that-tick maps to 0; no reset flag is fabricated.
    """
    require(type(public) is dict and set(public)==PUBLIC_KEYS,"Exact public schema")
    require(type(state) is dict and set(state)==STATE_KEYS,"Exact state schema")
    require(public["schema"]=="joint-current-at-due-fixed-deadline-v1" and
        public["deadline"]==6 and public["target_tick"]==6 and public["initial_budget"]==3,
        "Original fixed endpoint task")
    require(type(public["id"]) is str and 0<len(public["id"])<=256,"Bounded metadata identifier")
    for name in ("duration","drive","reliability","read_price","read_delay","packets","packet_sha256"):
        require(type(public[name]) is list and len(public[name])==6,"Six public schedule slots")
    durations=tuple(finite(v,"public duration",0.,2.) for v in public["duration"])
    require(all(v>0 for v in durations),"Strictly positive public duration")
    drives=tuple(integer(v,-1,1,"public drive") for v in public["drive"])
    reliabilities=tuple(finite(v,"public reliability",.5,1.) for v in public["reliability"])
    prices=tuple(finite(v,"read price",0.) for v in public["read_price"])
    delays=tuple(integer(v,1,2,"read delay") for v in public["read_delay"])
    latency=finite(public["latency_price"],"latency price",0.)
    repair=finite(public["repair_price"],"repair price",0.)
    failure=finite(public["failure_probability"],"decoder failure probability",0.,1.)
    prior=finite(public["prior_distance"],"public prior")
    require(prior in (.125,.375,.75),"Original public prior set")
    # Packet identifiers and hashes are intentionally excluded from the view.
    # They are acquisition/integrity metadata, not decoded physical information.
    tick=integer(state["tick"],0,6,"current tick")
    budget=integer(state["budget"],0,3,"remaining read budget")
    require(type(state["broken"]) is bool and type(state["terminal"]) is bool,"State booleans")
    require(not state["terminal"] and state["submitted"] is None,"Decision-time nonterminal state")
    elapsed=finite(state["elapsed"],"elapsed",0.)
    charges=finite(state["charges"],"charges",0.)
    pending=state["pending"]
    source=due=None
    if pending is not None:
        require(type(pending) is dict and set(pending)==PENDING_KEYS,"Pending schema")
        source=integer(pending["source_tick"],0,5,"pending source tick")
        due=integer(pending["due_tick"],1,6,"pending due tick")
        require(source<due and source<=tick<due and due==source+delays[source],
            "Pending request is causal and incomplete")
        require(not state["broken"],"Existing schema cannot be broken with a pending request")
    history=state["history"]
    require(type(history) is list and len(history)<=3,"Bounded successful observation history")
    rows=[];signed=[0]*6;presence=positive=0;last_tick=0
    for h in history:
        require(type(h) is dict and set(h)==HISTORY_KEYS,"Successful history schema")
        src=integer(h["source_tick"],0,5,"completed request source")
        obs_tick=integer(h["observation_tick"],1,tick,"completed observation tick")
        y=integer(h["observation"],0,1,"decoded binary symbol")
        reliability=finite(h["reliability"],"recorded reliability",.5,1.)
        require(src<obs_tick and obs_tick==src+delays[src] and obs_tick>last_tick,
            "Unique chronological current-at-due completions")
        require(word(reliability)==word(reliabilities[obs_tick-1]),
            "Reliability belongs to completion time, not request time")
        rows.append(SuccessfulObservation(src,obs_tick,y,word(reliability)))
        signed[obs_tick-1]=2*y-1
        presence |= 1<<(obs_tick-1)
        positive |= y<<(obs_tick-1)
        last_tick=obs_tick
    require(len(rows)+int(pending is not None)<=3-budget,"Successful and pending reads consume budget")
    expected_symbol=2*rows[-1].observation-1 if rows else 0
    expected_reliability=rows[-1].reliability_word if rows else word(.5)
    require(type(state["last_symbol"]) is int and state["last_symbol"]==expected_symbol
        and word(finite(state["last_reliability"],"last reliability",.5,1.))==expected_reliability,
        "Latest observation cache agrees with full successful history")
    schedule=(tuple(map(word,durations)),drives,tuple(map(word,reliabilities)),tuple(map(word,prices)),
        delays,word(prior),word(latency),word(repair),word(failure))
    return ObservableView(tick,budget,state["broken"],source,due,word(elapsed),word(charges),
        tuple(rows),tuple(signed),presence,positive,schedule)

def allowed_actions(view,public):
    before=view.tick<6
    read=before and view.budget>0 and not view.broken and view.pending_due_tick is None
    read=read and view.tick+public["read_delay"][view.tick]<=6 if before else False
    return (True,before,bool(read),before and view.broken,True,True)

def audit_completed_receipt(public,receipt):
    """Validate a retained nonterminal-transition receipt; return a read-only event.

    No packet is opened. Full receipt content/error strings and evaluator fields
    are never features. Terminal rows must use a separately bound post-decision
    feedback schema; no deadline label enters this decision-time interface.
    """
    require(type(receipt) is dict and all(k in receipt for k in
        ("before","after","action","completion","observation_tick","source_opened")),"Owner receipt fields")
    before=project_current_state(public,receipt["before"])
    action=integer(receipt["action"],0,5,"recorded action")
    require(allowed_actions(before,public)[action],"Recorded action was legal")
    require(action in (1,2,3),"Only nonterminal observation transitions in this interface")
    after=project_current_state(public,receipt["after"])
    require(after.tick==before.tick+1,"Exactly one public clock boundary")
    expected_elapsed=float(receipt["before"]["elapsed"])+public["duration"][before.tick]
    expected_charges=float(receipt["before"]["charges"])
    if action==2:expected_charges+=public["read_price"][before.tick]
    if action==3:expected_charges+=public["repair_price"]
    expected_charges+=public["latency_price"]*public["duration"][before.tick]
    require(after.elapsed_word==word(expected_elapsed) and after.charges_word==word(expected_charges),
        "Recorded time and fees use original operation order")
    require(after.budget==before.budget-int(action==2),"Read budget transition")
    source,due=before.pending_source_tick,before.pending_due_tick
    if action==2:source,due=before.tick,before.tick+public["read_delay"][before.tick]
    completing=due==after.tick
    expected_tick=due if completing else None
    expected_source=due-1 if completing else None
    require(type(receipt["observation_tick"]) is type(expected_tick)
        and type(receipt["source_opened"]) is type(expected_source)
        and receipt["observation_tick"]==expected_tick
        and receipt["source_opened"]==expected_source,"Current-at-due acquisition boundary")
    completion=receipt["completion"]
    require((completion is not None)==completing,"No early or invented completion")
    expected_history=before.successful_history
    expected_broken=False if action==3 else before.broken
    event="PUBLIC_CLOCK_ADVANCE"
    if completing:
        require(type(completion) is dict and type(completion.get("observation_tick")) is int
            and completion["observation_tick"]==due,"Completion is tied to the due boundary")
        require("failure" not in completion or type(completion["failure"]) is bool,
            "Failure marker is explicit boolean")
        if completion.get("failure",False):
            require(completion.get("observation") is None,"Failure is not a binary observation")
            expected_broken=True;event="DECODER_FAILURE"
        else:
            y=integer(completion.get("observation"),0,1,"Completed binary symbol")
            expected_history += (SuccessfulObservation(source,due,y,word(public["reliability"][due-1])),)
            event="BINARY_OBSERVATION_AT_DUE"
        source=due=None
    if action==3:
        # Existing REPAIR changes decoder availability. It is never mapped to
        # a physical state reset or a barrier-history erasure.
        event="DECODER_REPAIR"
    require(after.successful_history==expected_history and after.broken==expected_broken
        and after.pending_source_tick==source and after.pending_due_tick==due,
        "Original causal history, decoder and pending transition")
    return {"schema":"fit53-observed-transition-view-v1","before":before,"after":after,
        "action":ACTIONS[action],"observable_event":event,
        "physical_reset_event":"UNAVAILABLE_IN_BOUND_SCHEMA",
        "barrier_event":"UNAVAILABLE_IN_BOUND_SCHEMA",
        "oracle_law_used":False,"new_observation_acquired":False,
        "raw_content_excluded":True,"original_state_mutated":False}
