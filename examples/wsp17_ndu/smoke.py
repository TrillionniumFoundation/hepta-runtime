"""Independent decimal and subset oracle for the compiled Rust/HIA program."""
from decimal import Decimal
from fractions import Fraction
from itertools import combinations
import hashlib
import json
import math
from pathlib import Path
import subprocess
import sys

EXE = Path(__file__).parent / 'target' / 'debug' / 'wsp17-ndu'
CUTS = [s for k in range(3) for s in combinations(range(16), k)]


def run(raw):
    return json.loads(subprocess.check_output([EXE], input=raw))


def synthetic():
    def path(j, nonzero):
        values = [2.1234567899 if i < nonzero else 0 for i in range(16)]
        fees = {f: [[values]*3 for _ in range(2)] for f in ['0', '0.5']}
        return dict(id=str(j), quote_gaps=0, daily=fees)
    q = dict(version='wsp17.ndu.v1', search_expectation=False,
             paths=[path(0, 0), path(1, 2), path(2, 3)])
    r = check(json.dumps(q).encode())
    assert r['offline_pick'] == '2'
    assert r['reports'][2]['worst'] == [2123456789]*2
    for key, item in [('quote_gaps', 1), ('id', '0'), ('unexpected', True)]:
        trial = json.loads(json.dumps(q))
        trial['paths'][2][key] = item
        bad = subprocess.run([EXE], input=json.dumps(trial).encode(), capture_output=True)
        assert bad.returncode and not bad.stdout
    print('Synthetic positive, sparse, idle and three refusal cases passed')


def check(raw):
    request = json.loads(raw, parse_float=Decimal)
    r = run(raw)
    assert r['input_sha256'] == hashlib.sha256(raw).hexdigest()
    assert r['live_writes'] == 0 and not r['deployment_authorized']
    tables = []
    best = None
    for i, (policy, report) in enumerate(zip(request['paths'], r['reports'], strict=True)):
        lanes = [[math.floor(Fraction(x)*10**9) for x in row]
                 for fee in ('0', '0.5') for metric in policy['daily'][fee] for row in metric]
        tables.append(lanes)
        lows = [min(sum(v for j, v in enumerate(row) if j not in cut) for cut in CUTS)
                for row in lanes]
        worst = [min(lows[m:m+3]+lows[m+6:m+9]) for m in (0, 3)]
        assert worst == report['worst'] and report['admit_offline'] == (min(worst)>0)
        if min(worst)>0:
            best = max((worst[1], worst[0], -i), best or (0, 0, 0))
    assert r['offline_pick'] == (request['paths'][-best[2]]['id'] if best else None)
    mix = r['expectation_only']
    if mix and mix['positive_expectation']:
        weights = mix['weights']
        assert sum(weights) == 256
        lo = []
        for k in range(12):
            row = [sum(w*t[k][d] for w, t in zip(weights, tables, strict=True))
                   for d in range(16)]
            lo.append(min(sum(v for j, v in enumerate(row) if j not in cut) for cut in CUTS))
        assert [min(lo[m:m+3]+lo[m+6:m+9]) for m in (0,3)] == mix['worst_numerators']
    return r


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('checks require Python assertions')
    synthetic()
    if len(sys.argv)>1:
        print(json.dumps(check(Path(sys.argv[1]).read_bytes()), sort_keys=True))
