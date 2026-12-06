#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete fallible getrandom/open/poll/read paths and independent cache calls."""
FD=1073741000

def step(kind,arg=0,n=0,value=0,errno=0,seed=0):
    return dict(kind=kind,arg=arg,n=n,value=value,errno=errno,seed=seed)

def probe(error=0,value=None):
    return step(2,value=(0 if not error else -1) if value is None else value,errno=error)

def fill(n=16,value=None,error=0,seed=17,kind=2,fd=0):
    return step(kind,fd,n,(-1 if error else n) if value is None else value,error,seed)

def fallback_prefix(fd=FD,error=38):
    return [probe(error),step(7,0,value=fd),step(8,fd,value=1),step(9,fd),step(7,1,value=fd+1)]

def cases():
    rows=[]
    def add(name,steps,calls=None):
        rows.append(dict(id=name,steps=steps,calls=[[0]*16] if calls is None else calls))
    add("empty-skips-initialization",[],[[]])
    for n in (1,7,8,15,16,17,255,256,4095,4096):
        add("size-"+str(n),[probe(),fill(n)],[[0xA5]*n])
    add("cache-first-and-second",[probe(),fill(),fill(seed=31)])
    rows[-1]["calls"]=[[0]*16,[0xA5]*16]
    for error in (4,11,5,13,22,75,4095,0):
        add("probe-other-error-"+str(error),[probe(error,value=-1),fill()])
    for value in (-2,1,2147483647):
        add("probe-available-result-"+str(value),[probe(22,value=value),fill()])
    for error in (1,38):
        add("probe-fallback-"+str(error),fallback_prefix(error=error)+[fill(kind=11,fd=FD+1)])
    for value in (0,-2,-2147483648,17,2147483647):
        add("getrandom-impossible-count-"+str(value),[probe(),fill(value=value,error=0)])
    for error in (1,2,5,11,13,22,38,75,4095,0):
        add("getrandom-fill-error-"+str(error),[probe(),fill(value=-1,error=error)])
    add("getrandom-EINTR",[probe(),fill(error=4),fill(seed=33)])
    add("getrandom-repeated-EINTR",[probe(),fill(error=4),fill(error=4),fill(seed=35)])
    add("getrandom-partial",[probe(),fill(value=3),fill(n=13,value=7,seed=31),fill(n=6,seed=57)])
    add("getrandom-partial-EINTR",[probe(),fill(value=5),fill(n=11,error=4),fill(n=11,seed=91)])
    for error in (5,11,0):
        add("getrandom-partial-error-"+str(error),[probe(),fill(value=7),fill(n=9,value=-1,error=error)],[[0xA5]*16])
    for fd in (0,1,2,FD,2147483646):
        add("fallback-FD-"+str(fd),fallback_prefix(fd)+[fill(kind=11,fd=fd+1)])
    # The permanent descriptor itself may be zero independently of the polled FD.
    for fd in (0,1,2,2147483647):
        add("fallback-cached-FD-"+str(fd),fallback_prefix()[:-1]+[step(7,1,value=fd),fill(kind=11,fd=fd)])
    for error in (1,2,5,11,13,24,0):
        add("random-open-error-"+str(error),[probe(38),step(7,value=-1,errno=error)])
    add("random-open-EINTR",[probe(38),step(7,value=-1,errno=4)]+fallback_prefix()[1:]+[fill(kind=11,fd=FD+1)])
    for error in (4,11):
        add("random-poll-retry-"+str(error),[probe(38),step(7,value=FD),step(8,FD,value=-1,errno=error),step(8,FD,value=1),step(9,FD),step(7,1,value=FD+1),fill(kind=11,fd=FD+1)])
    for error in (1,5,9,22,0):
        add("random-poll-error-"+str(error),[probe(38),step(7,value=FD),step(8,FD,value=-1,errno=error),step(9,FD)])
    for error in (4,9,5):
        add("random-close-ignored-"+str(error),[probe(38),step(7,value=FD),step(8,FD,value=1),step(9,FD,value=-1,errno=error),step(7,1,value=FD+1),fill(kind=11,fd=FD+1)])
    for error in (1,2,5,11,13,24,0):
        add("urandom-open-error-"+str(error),fallback_prefix()[:-1]+[step(7,1,value=-1,errno=error)])
    add("urandom-open-EINTR",fallback_prefix()[:-1]+[step(7,1,value=-1,errno=4),step(7,1,value=FD+1),fill(kind=11,fd=FD+1)])
    for error in (1,2,5,11,13,22,0):
        add("urandom-read-error-"+str(error),fallback_prefix()+[fill(kind=11,fd=FD+1,value=-1,error=error)])
    for value in (0,-2,17,2147483647):
        add("urandom-read-count-"+str(value),fallback_prefix()+[fill(kind=11,fd=FD+1,value=value)])
    add("urandom-partial-EINTR",fallback_prefix()+[fill(kind=11,fd=FD+1,value=4),fill(kind=11,fd=FD+1,n=12,error=4),fill(kind=11,fd=FD+1,n=12,seed=87)])
    add("urandom-sticky-FD-after-read-error",fallback_prefix()+[fill(kind=11,fd=FD+1,error=5),fill(kind=11,fd=FD+1,seed=91)],[[0]*16,[0]*16])
    add("urandom-FD-not-committed-after-open-error",[probe(38),step(7,value=-1,errno=13)]+fallback_prefix()[1:]+[fill(kind=11,fd=FD+1)],[[0]*16,[0]*16])
    add("urandom-FD-not-committed-after-poll-error",[probe(38),step(7,value=FD),step(8,FD,value=-1,errno=5),step(9,FD)]+fallback_prefix()[1:]+[fill(kind=11,fd=FD+1)],[[0]*16,[0]*16])
    add("getrandom-sticky-failed-fill",[probe(),fill(error=5),fill(seed=99)],[[0]*16,[0]*16])
    for threads in (2,16):
        for fallback in (False,True):
            rows.append(dict(id=f"concurrent-{threads}-{fallback}",threads=threads,fallback=fallback,steps=[],calls=[]))
        rows.append(dict(id=f"concurrent-{threads}-mixed",threads=threads,mixed=True,steps=[],calls=[]))
    assert len({r['id'] for r in rows})==len(rows)
    return rows
