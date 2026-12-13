"""Aggregate preceding quote activity at fixed decision times. No future labels."""
from pathlib import Path
from collections import Counter
from functools import lru_cache
import base64
import gzip
import struct
import datetime as dt
import hashlib
import json
import sys

sys.dont_write_bytecode = True
root = Path.cwd()
merged = root/"merged"
work = root.parent
HOUR = 3600000



def sha(b):
    return hashlib.sha256(b).hexdigest()


def checked(path,expected):
    raw = path.read_bytes()
    if sha(raw)!=expected:
        raise ValueError("invalid archive binding")
    return raw


wire = sys.stdin.buffer.read()
if sha(wire)!="0afced4551f3d6f6b29320b14f2769150afda32e1240a0dc23a8cc4eb96d6048":
    raise ValueError("wrong request list")
queries = json.loads(wire)
contract_hash = "55917dd1a1f158b9ef927d70b0c9f1f9d8d7065eddba0cf01f2307df7ad7a24d"
checked(root/"public_tick_contract.py",contract_hash)
checked(merged/"public_tick_contract.py",contract_hash)
sys.path.insert(0,str(root))
import public_tick_contract as c
if Path(c.__file__).resolve()!=(root/"public_tick_contract.py").resolve():
    raise ValueError("quote contract mismatch")
provenance = json.loads(checked(merged/"provenance.json",
                        "bc6afa38828174958090887ba528467abc5fe3d8d0749fe507de7e96de163f1b"))
if len(provenance)!=312:
    raise ValueError("merged hour count")
# Reproduce the per-hour slicing in the frozen settlement driver, including
# the preceding hour only when the immediately preceding entry is consecutive.
positions = {}
previous = None
for name,_,digest in provenance:
    key = name
    t = dt.datetime.strptime(key,"%Y-%m-%d-%H.bi5").replace(tzinfo=dt.timezone.utc)
    hour = int(t.timestamp()//3600)
    positions[hour] = (name,digest,previous==hour-1)
    previous = hour

seen = {}
issues = Counter()


@lru_cache(maxsize=4)
def load(fresh,hour):
    if fresh:
        name,digest,_ = positions[hour]
        b = checked(merged/"ticks"/name,digest)
    else:
        name = dt.datetime.fromtimestamp(hour*3600,dt.timezone.utc).strftime("%Y-%m-%d-%H.bi5")
        options = {sha(b):b for path in work.glob("wsp*/ticks/"+name)
                   if path.is_file() and (b:=path.read_bytes())}
        if len(options)!=1:
            if options:
                issues["old_conflict"] += 1
            return None
        digest,b = next(iter(options.items()))
    seen[("merged/" if fresh else "old/")+name] = digest
    try:
        return list(c.group_timestamps(c.decode_hour(b,hour*HOUR)[0]))
    except c.ContractError:
        issues["decode"] += 1
        return None


def extract(groups,q):
    # A historical request made at t has exhausted its waiting allowance by q
    # only if t<=q-5000. Count uncovered integer milliseconds by interval union.
    left,stop = q-300000,q-5000
    t = [x.event_ms for x in groups if left<=x.event_ms<=q and not x.ambiguous]
    ambiguous = sum(x.ambiguous for x in groups if left<=x.event_ms<=q)
    gap = max(b-a for a,b in zip([left]+t,t+[q]))
    last,covered = left-1,0
    for event in t:
        lo,hi = max(left,event-5000,last+1),min(stop,event)
        if lo<=hi:
            covered += hi-lo+1
            last = hi
    missed = stop-left+1-covered
    return len(t),sum(v>=q-60000 for v in t),gap,missed,ambiguous


encoded = bytearray()
counts = Counter()
for q,age,k in queries:
    hour = q//HOUR
    fresh = k in "BCF"
    history = []
    if fresh:
        _,_,continuous = positions[hour]
        previous_available = continuous
    else:
        previous_available = True
    if q-900000<hour*HOUR and previous_available:
        prior = load(fresh,hour-1)
        if prior is not None:
            history.extend(x for x in prior if q-900000<=x.event_ms<=q)
        elif q-300000<hour*HOUR:
            issues["required_prior_absent"] += 1
        else:
            counts["optional_prior_absent"] += 1
    this_hour = load(fresh,hour)
    if this_hour is None:
        issues["hour_absent"] += 1
        continue
    history.extend(x for x in this_hour if q-900000<=x.event_ms<=q)
    try:
        anchor = c.select_history(history,q)[-1].event_ms
    except c.ContractError:
        issues["history"] += 1
        continue
    if anchor!=q-age:
        issues["anchor"] += 1
        continue
    n,m,gap,miss,ambiguous = extract(history,q)
    encoded.extend(struct.pack("<HHIIB",n,m,gap,miss,ambiguous))
    counts["rows"] += 1
    counts["ambiguous_total"] += ambiguous
blob = base64.b64encode(gzip.compress(bytes(encoded),mtime=0)).decode()
print(json.dumps(dict(batch=sha(wire),sha256=sha(encoded),hours=len(seen),counts=counts,
                      archive=sha(json.dumps(seen,sort_keys=True).encode()),issues=issues,
                      chars=len(blob)),sort_keys=True,separators=(",",":")))
if not issues and counts["rows"]==2569:
    for i in range(0,len(blob),6000):
        print(i,blob[i:i+6000])
