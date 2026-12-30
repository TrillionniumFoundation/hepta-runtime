# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Use only paired elapsed times for a named pair of schedules and a fixed target context."""
from fractions import Fraction
from hashlib import sha256
import json
from random import Random
from statistics import median

PRIMARY = (67103327,61030869)
FRESH = (2039417,68012101)
MARGIN_PPM = 50000


def require(ok):
    if not ok:
        raise ValueError("timing context")


def validate(raw,meta,seeds):
    rows = list(map(json.loads,raw.splitlines()))
    require(len(rows)==192 and len({r[4] for r in rows})==192)
    require(meta["count"]==262144 and len(meta["names"])==len(set(meta["names"]))==16)
    require(meta["cpu"]=="Apple M5" and meta["os"]=="26.6.2")
    require(tuple(meta["seeds"])==seeds)
    for i,seed in enumerate(seeds):
        rng = Random(seed)
        order = [(j,k) for j in range(4) for k in range(24)]
        rng.shuffle(order)
        for run,(j,k) in enumerate(order):
            r = rows[i*96+run]
            require(r[:5]==[seed,run,j,k,rng.randrange(1,2**32)] and len(r[5])==16)
            for v in r[5]:
                require(len(v)==5 and all(type(x) is int and x>0 for x in v[:4])
                        and type(v[4]) is int and 0<=v[4]<2**32)
    return rows


def evaluate(rows,i,margin=MARGIN_PPM):
    require(type(margin) is int and MARGIN_PPM<=margin<=999999 and len(rows)==192)
    detail = []
    for group in (rows[:96],rows[96:]):
        wins = [0]*4
        ratios = []
        for r in group:
            trial,_,_,prior,_ = r[5][i]
            ratios.append(Fraction(trial,prior))
            if trial*1000000 <= prior*(1000000-margin):
                wins[r[2]] += 1
        # Each run has 96 observations in four balanced link orders.
        detail.append(dict(seed=group[0][0],wins=wins,observations=96,
                           median_ppm=round(1000000*median(ratios)),passed=sum(wins)>=64 and min(wins)>=13))
    return dict(rounds=detail,passed=all(v["passed"] for v in detail),margin_ppm=margin)


def freeze(raw,meta,old,new):
    rows = validate(raw,meta,PRIMARY)
    decisions = {}
    for i,name in enumerate(meta["names"]):
        rec = evaluate(rows,i)
        require(meta["files"]["leaf"][i]==new[name][2] and new[name][:2]==old[name][:2])
        same = old[name][2]==new[name][2]
        decisions[name] = dict(prior=old[name][2],alternative=new[name][2],evidence=rec,
                               choose=not same and rec["passed"],identical=same)
    return dict(choices=decisions,observed_sha256=sha256(raw).hexdigest(),planned_seeds=FRESH,
                policy="At least 5% lower elapsed time in 64/96 trials per seed, including 13/24 per link order.")
