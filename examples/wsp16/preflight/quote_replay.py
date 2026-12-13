"""Read only the historical quote files for one hash-bound verification batch."""
from pathlib import Path
from collections import Counter
from functools import lru_cache
import bisect
import datetime as dt
import hashlib
import json
import sys

sys.dont_write_bytecode = True
root = Path.cwd()
merged = root/"merged"
work = root.parent
HOUR = 3600000
LAGS = (1,250,1000)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def checked(path,expected):
    raw = path.read_bytes()
    if sha(raw)!=expected:
        raise ValueError("invalid archive binding")
    return raw


wire = sys.stdin.buffer.read()
if sha(wire)!="143f38b662488acbf5131ee1b928905cfba6636f0fcf3f073f0b621fce03079b":
    raise ValueError("wrong request list")
queries = json.loads(wire)
contract_hash = "55917dd1a1f158b9ef927d70b0c9f1f9d8d7065eddba0cf01f2307df7ad7a24d"
checked(root/"public_tick_contract.py",contract_hash)
checked(merged/"public_tick_contract.py",contract_hash)
sys.path.insert(0,str(root))
import public_tick_contract as c
if Path(c.__file__).resolve()!=(root/"public_tick_contract.py").resolve():
    raise ValueError("quote contract mismatch")
manifest = json.loads(checked(merged/"merged.json",
                      "8158b1401ffff610e3fd720e4f2d442775a9b4f3d324b1f45f910e22f74bf21b"))
provenance = json.loads(checked(merged/"provenance.json",
                        "bc6afa38828174958090887ba528467abc5fe3d8d0749fe507de7e96de163f1b"))
if len(provenance)!=312 or len(manifest["days"])!=312:
    raise ValueError("merged hour count")
# Reproduce the per-hour slicing in the frozen settlement driver, including
# the preceding hour only when the immediately preceding entry is consecutive.
positions = {}
previous = None
for day,(name,_,digest) in zip(manifest["days"],provenance):
    key = "%s-%02d.bi5"%(day["day"],day["start_hour"])
    if key!=name or manifest["files"][name]["sha"]!=digest:
        raise ValueError("schedule binding")
    t = dt.datetime.strptime(key,"%Y-%m-%d-%H.bi5").replace(tzinfo=dt.timezone.utc)
    hour = int(t.timestamp()//3600)
    positions[hour] = (day["part"],name,digest,previous==hour-1)
    previous = hour

seen = {}
issues = Counter()


@lru_cache(maxsize=4)
def load(fresh,hour):
    if fresh:
        _,name,digest,_ = positions[hour]
        b = checked(merged/"ticks"/name,digest)
    else:
        name = dt.datetime.fromtimestamp(hour*3600,dt.timezone.utc).strftime("%Y-%m-%d-%H.bi5")
        options = {sha(b):b for path in work.glob("wsp*/ticks/"+name)
                   if path.is_file() and (b:=path.read_bytes())}
        if len(options)!=1:
            issues["old_conflict" if options else "old_absent"] += 1
            return None
        digest,b = next(iter(options.items()))
    seen[("merged/" if fresh else "old/")+name] = digest
    try:
        return list(c.group_timestamps(c.decode_hour(b,hour*HOUR)[0]))
    except c.ContractError:
        issues["decode"] += 1
        return None


def settle(groups,times,decision,lag):
    i = bisect.bisect_left(times,decision+lag)
    if i==len(times) or times[i]>decision+lag+5000:
        return "entry_wait",None,None
    j = bisect.bisect_left(times,times[i]+300000)
    if j==len(times) or times[j]>times[i]+305000:
        return "exit_wait",None,times[i]
    conflict = any(x.ambiguous for x in groups[i:j+1])
    gap = any(b-a>30000 for a,b in zip(times[i:j],times[i+1:j+1]))
    if gap or conflict:
        why = "both" if gap and conflict else "path_gap" if gap else "timestamp_conflict"
        return why,None,times[i]
    b,a = groups[i].price_pairs[0]
    d,h = groups[j].price_pairs[0]
    return "ok",[round(1e12*x/(a+b))for x in (d+h-a-b,a-b+h-d)],times[i]


checks = Counter()
capture = {key:{lag:Counter()for lag in LAGS}for key in "TNDYWXZBCF"}
for decision,anchor,focus,expected,key in queries:
    hour = decision//HOUR
    fresh = key in "BCF"
    if fresh:
        part,_,_,continuous = positions[hour]
        if part!=key:
            raise ValueError("unexpected merged partition")
        needed = [hour-1,hour] if continuous else [hour]
    else:
        needed = list(range((decision-900000)//HOUR,(decision+311000)//HOUR+1))
    sources = [load(fresh,h) for h in needed]
    if any(src is None for src in sources):
        checks["unavailable"] += 1
        continue
    groups = [x for src in sources for x in src if decision-900000<=x.event_ms<=decision+311000]
    times = [x.event_ms for x in groups]
    try:
        history = c.select_history(groups,decision)
    except c.ContractError:
        checks["history_rejected"] += 1
        continue
    if history[-1].event_ms!=anchor:
        checks["anchor_mismatch"] += 1
        continue
    checks["focus" if focus else "control"] += 1
    for lag,old in zip(LAGS,expected):
        reason,got,_ = settle(groups,times,decision,lag)
        if old is None:
            capture[key][lag][reason] += 1
            checks[reason] += 1
            alternative,_,entry = settle(groups,times,anchor,lag)
            if alternative=="ok":
                checks["hypothetical_anchor_fill"] += 1
            if entry is not None and entry<decision:
                checks["hypothetical_early_entry"] += 1
        elif got is None or max(abs(x-y)for x,y in zip(old,got))>1:
            checks["known_mismatch"] += 1
        else:
            checks["known_match"] += 1
print(json.dumps(dict(batch=sha(wire),checked_hours=len(seen),issues=issues,counts=checks,
                      missing=capture,archive=sha(json.dumps(seen,sort_keys=True).encode())),
                 sort_keys=True,separators=(",",":")))
