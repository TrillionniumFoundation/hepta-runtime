"""Original WSP29 exact terminal-label and time semantics; no model imports."""
from fractions import Fraction as F
import copy
import struct

def terminal_label(mask,rewards):
    """Expected point-law rewards only; no epsilon or realized trajectory label."""
    if len(mask)!=6 or any(type(v) is not bool for v in mask):
        raise ValueError("six explicit boolean mask entries required")
    legal=[a for a in (0,4,5) if mask[a]]
    if any(a not in rewards or not isinstance(rewards[a],F) for a in legal):
        raise ValueError("exact legal terminal rewards required")
    best=max((rewards[a] for a in legal),default=None)
    target=[a for a in legal if rewards[a]==best]
    result=dict(terminal_optimal_set=target,all_legal_terminal_rewards={str(a):str(rewards[a]) for a in legal},
        full_policy_action_target=False)
    if not mask[4] or not mask[5]:
        return dict(result,role="excluded_submits_not_both_legal",label=None,
            gap_exact=None,optimal_submit_set=[])
    gap=rewards[5]-rewards[4]
    if gap==0:
        return dict(result,role="zero_gap_tie",label=None,gap_exact="0",optimal_submit_set=[4,5])
    return dict(result,role="strict_terminal_direction",label=1 if gap>0 else -1,
        gap_exact=str(gap),optimal_submit_set=[5] if gap>0 else [4])


def time_metadata(public,state):
    tick=int(state["tick"]);target=int(public["target_tick"])
    pending=copy.deepcopy(state.get("pending"))
    history=copy.deepcopy(state.get("history",[]))
    return dict(current_tick=tick,target_tick=target,deadline=int(public["deadline"]),
        remaining_ticks=target-tick,elapsed_binary64_hex=struct.pack("<d",float(state["elapsed"])).hex(),
        remaining_declared_duration_exact=str(sum((F(float(x)) for x in public["duration"][tick:target]),F(0))),
        pending_source_tick=None if pending is None else pending["source_tick"],
        pending_due_tick=None if pending is None else pending["due_tick"],
        history_observation_ticks=[x["observation_tick"] for x in history],
        target_semantics="sign at fixed target_tick, including an early submit",
        read_semantics="observation at completion/observation_tick",
        repair_semantics="decoder recovery; no new physical reset assumption")

