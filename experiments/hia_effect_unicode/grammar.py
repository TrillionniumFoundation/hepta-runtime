# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""All-length equivalence of the local predicate and the RFC 3629 octet grammar."""
from collections import deque
from inputs import require

BASE = (0,0,0)


def grammar(state,x):
    remaining,lo,hi = state
    if remaining:
        if x<lo or x>hi:
            return None
        return BASE if remaining==1 else (remaining-1,128,191)
    if x<=127:
        return BASE
    if 194<=x<=223:
        return (1,128,191)
    if x==224:
        return (2,160,191)
    if 225<=x<=236 or 238<=x<=239:
        return (2,128,191)
    if x==237:
        return (2,128,159)
    if x==240:
        return (3,144,191)
    if 241<=x<=243:
        return (3,128,191)
    if x==244:
        return (3,128,143)
    return None


def local(history,x):
    a,b,c = history
    needs = a>=192 or b>=224 or c>=240
    lead = x>=192
    invalid = needs ^ (x>=128) ^ lead
    invalid |= lead and ((x-194)&255)>50
    invalid |= a==224 and x<160
    invalid |= a==237 and x>=160
    invalid |= a==240 and x<144
    invalid |= a==244 and x>=144
    return not invalid


def complete(h):
    return h[0]<192 and h[1]<224 and h[2]<240


def signature(x):
    # These are all tests of a past byte in "local" and "complete".
    return x>=192,x>=224,x>=240,x==224,x==237,x==240,x==244


def cover():
    classes = {}
    rep = [classes.setdefault(signature(x),x) for x in range(256)]
    start = BASE,(0,0,0)
    work = deque([start])
    seen = {start}
    edges = reject = 0
    while work:
        state,hist = work.popleft()
        require((state==BASE)==complete(hist),"finish")
        for x in range(256):
            ref = grammar(state,x)
            require(local(hist,x)==(ref is not None),"prefix mismatch")
            edges+=1
            if ref is None:
                reject+=1
                continue
            target = ref,(rep[x],hist[0],hist[1])
            if target not in seen:
                seen.add(target)
                work.append(target)
    # Masked inactive lanes are zero for all four vectors. An all-ASCII
    # valid payload never requires the second pass.
    require(local((0,0,0),0),"inactive")
    for x in range(128):
        require(grammar(BASE,x)==BASE and rep[x]==0,"ASCII")
    for k in range(65):
        active = ((1<<64)-1)&((1<<k)-1)
        require(active.bit_count()==k,"tiny mask")
    return dict(past_classes=len(classes),states=len(seen),transitions=edges,rejections=reject,
                acceptance_checks=len(seen),inactive=True,ascii=128,widths=65)
