"""Same five quality gates; exact two fixed axis proposals, no risk-optimum claim."""
from finite_pool import acceptance,require,rational

def compare_actions(reference,actual,masks):
    require(type(reference) is list and type(actual) is list and
            len(reference)==len(actual)==len(masks),"complete two action vectors")
    for r,a,m in zip(reference,actual,masks,strict=True):
        require(type(r) is int and type(a) is int and 0<=r<6 and 0<=a<6 and
                len(m)==6 and m[r] and m[a],"both reference and actual actions legal")
    return {"disagreements":sum(r!=a for r,a in zip(reference,actual,strict=True)),
            "actual_actions_are_authoritative":True,
            "reference_agreement_is_an_acceptance_gate":False}

def select_actual(evaluations,points):
    require(set(evaluations)=={0,1} and len(points)==2 and
            [p["ordinal"] for p in points]==[0,1],"both fixed actual endpoints must complete")
    accepted=[]
    for i in (0,1):
        e=evaluations[i]
        require(e["status"] in ("LOCAL_RESEARCH_ACCEPT","REJECT_RETAIN_A"),"complete actual gate decision")
        if e["status"]=="LOCAL_RESEARCH_ACCEPT":
            accepted.append((rational(e["delta_J_exact"]),
                             abs(rational(points[i]["actual_delta_exact"])),i))
    accepted.sort(key=lambda x:(-x[0],x[1],x[2]))
    return accepted[0][2] if accepted else None
