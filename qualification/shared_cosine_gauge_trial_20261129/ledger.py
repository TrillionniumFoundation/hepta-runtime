"""Replay bounded native charge records, preserving unresolved work instead of inventing zero."""
from contract import strict_json


def prefix(raw, allow_truncated=False):
    rows,active,done,failed=[],{}, {},set()
    lines=raw.splitlines(keepends=True)
    truncated=False
    for number,line in enumerate(lines):
        try:
            row=strict_json(line)
        except ValueError:
            if allow_truncated and number==len(lines)-1 and not line.endswith(b"\n"):
                truncated=True
                break
            raise
        if len(rows)>=64 or type(row["id"]) is not int or row["id"]<0:
            raise ValueError("bounded native ledger identity")
        ident,event=row["id"],row["event"]
        if event=="started":
            upper=row["charged_upper_bounds"]
            if ident!=sum(x["event"]=="started" for x in rows) or ident in active:
                raise ValueError("native operation starts must be unique and ordered")
            if not isinstance(upper,dict) or any(type(v) is not int or v<0 for v in upper.values()):
                raise ValueError("finite integer native upper counts")
            active[ident]=upper
        elif event=="completed":
            if ident not in active or ident in failed or row["exact_cost"]!=active[ident]:
                raise ValueError("native completion is not its pending operation")
            for key,value in active.pop(ident).items():
                done[key]=done.get(key,0)+value
        elif event=="failed":
            if ident not in active or ident in failed:
                raise ValueError("native failure is not its pending operation")
            failed.add(ident)
        else:
            raise ValueError("unknown native cost event")
        rows.append(row)
    unknown={}
    for upper in active.values():
        for key,value in upper.items():
            unknown[key]=unknown.get(key,0)+value
    return dict(completed=done,unresolved_upper=unknown,unresolved_operations=len(active),
        cost_ledger=rows,truncated_tail=truncated,unknown_is_not_zero_consumption=True)


def verify(raw, summary, upper):
    replay=prefix(raw)
    for key in ("completed","unresolved_upper","unresolved_operations","cost_ledger"):
        if replay[key]!=summary[key]:
            raise ValueError("native summary differs from durable charge records")
    for key in set(replay["completed"])|set(replay["unresolved_upper"]):
        if key not in upper or replay["completed"].get(key,0)+replay["unresolved_upper"].get(key,0)>upper[key]:
            raise ValueError("native charge exceeds predeclared upper")
    return replay
