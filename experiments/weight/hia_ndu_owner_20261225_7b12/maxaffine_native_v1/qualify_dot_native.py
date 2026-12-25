# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded synthetic native/Fraction differential and atomic refusal matrix."""
import argparse
from fractions import Fraction
import json
from pathlib import Path
import random
import resource
import signal
import struct
import time
from endpoint_codec import encode,convert
from dot_contract import *
from dot_native import NativeKernel


def inputs(vectors,belief,**changes):
    context=dict(vectors=len(vectors),root=0,node=0,action=1,first_vector=0,
                 belief_index=0,tick=0,mask=55)
    context.update(changes)
    binding={name:sha(("synthetic-alpha48:"+name).encode()) for name in DIGESTS if name!="profile"}
    raw=struct.pack("<%dq"%(len(vectors)*66),*(word for vector in vectors for pair in vector for word in pair))
    weights,_=convert(raw)
    binding["weights"]=sha(weights)
    return pack(context,binding,belief),weights,OUTPUT_BASE+16*len(vectors)


def cases():
    valid=[];invalid=[]
    vertex=[(Q,Q)]+[(0,0)]*32
    uniform=[(Q//33,(Q+32)//33)]*33
    for value in (LOWER,-Q,-1,0,1,Q):
        valid.append(("constant-"+str(value),inputs([[(value,value)]*33],vertex)))
    valid.append(("separate-lower-upper-max",inputs([[(0,1)]*33,[(1,1)]*33],vertex)))
    valid.append(("first-vector-tie",inputs([[(Q,Q)]*33]*3,uniform)))
    rng=random.Random(202612250148)
    for index,count in enumerate((1,2,7,16,33,64,64,64)):
        masses=[rng.randrange(1,10000) for _ in range(33)]
        total=sum(masses)
        belief=[(mass*Q//total,-((-mass*Q)//total)) for mass in masses]
        vectors=[]
        for _ in range(count):
            vector=[]
            for _ in range(33):
                lower=rng.randrange(LOWER,UPPER+1)
                upper=lower+int(lower<UPPER and rng.randrange(2))
                vector.append((lower,upper))
            vectors.append(vector)
        valid.append(("seeded-"+str(index),inputs(vectors,belief)))
    extrema=[LOWER,LOWER+1,-(1<<24)-1,-(1<<24),-(1<<24)+1,-1,0,1,
             (1<<24)-1,1<<24,(1<<24)+1,Q-1,Q]
    for index,mass in enumerate((0,1,(1<<24)-1,1<<24,(1<<24)+1,Q//2,Q-1,Q)):
        belief=[(mass,mass),(Q-mass,Q-mass)]+[(0,0)]*31
        vectors=[[(value,value)]*33 for value in extrema]
        valid.append(("radix-carry-"+str(index),inputs(vectors,belief)))
    descriptor,weights,extent=inputs([[(0,0)]*33]*64,uniform)
    def add(label,first=descriptor,second=weights,length=extent,status=11):
        invalid.append((label,(first,second,length),status))
    for length in (0,1,INPUT_BYTES-1):add("short-descriptor-"+str(length),descriptor[:length],status=10)
    add("long-descriptor",descriptor+b"\0",status=10)
    for offset,value,code in ((0,0,11),(8,2,11),(24,32,11),(32,47,11),(16,0,12),(16,65,12),
        (40,3,12),(48,4096,12),(56,6,12),(64,16384,12),(72,35,12),(80,7,12),(88,63,12)):
        damaged=bytearray(descriptor);struct.pack_into("<Q",damaged,offset,value)
        add("header-"+str(offset)+"-"+str(value),bytes(damaged),status=code)
    damaged=bytearray(descriptor);damaged[96]^=1;add("profile",bytes(damaged))
    for offset in range(128,HEADER,32):
        damaged=bytearray(descriptor);damaged[offset:offset+32]=bytes(32)
        add("missing-identity-"+str(offset),bytes(damaged),status=14)
    for body in (b"",weights[:-1],weights+b"\0"):add("weight-extent-"+str(len(body)),second=body,status=13)
    for length in (0,extent-8,extent+8):add("output-extent-"+str(length),length=length,status=13)
    for label,word in (("negative-zero",1<<63),("subnormal",1),("infinite",2047<<52),
        ("nan",(2047<<52)|1),("off-grid",(975<<52)|1),("too-large",encode(Q)+16)):
        damaged=bytearray(descriptor);struct.pack_into("<Q",damaged,HEADER,word)
        add("belief-"+label,bytes(damaged),status=15)
        damaged=bytearray(weights);struct.pack_into("<Q",damaged,len(weights)-8,word)
        add("last-weight-"+label,second=bytes(damaged),status=17)
    for label,pairs,status in (("zero-sum",[(0,0)]*33,16),
        ("large-sum",[(Q,Q)]*2+[(0,0)]*31,16),
        ("negative",[(-1,0)]+[(0,0)]*32,15),
        ("wide",[(0,2)]+[(0,0)]*32,15),
        ("reversed",[(1,0)]+[(0,0)]*32,15)):
        damaged=descriptor[:HEADER]+struct.pack("<66Q",*(encode(word) for pair in pairs for word in pair))
        add("belief-"+label,damaged,status=status)
    for label,pair in (("wide",(0,2)),("reversed",(1,0))):
        damaged=bytearray(weights);struct.pack_into("<2Q",damaged,len(weights)-16,*(encode(word) for word in pair))
        add("last-weight-"+label,second=bytes(damaged),status=17)
    return valid,invalid


def save(path,value):
    with path.open("x") as stream:
        json.dump(value,stream,sort_keys=True,allow_nan=False);stream.write("\n")


def main(options):
    started,cpu=time.monotonic(),time.process_time()
    children_before=resource.getrusage(resource.RUSAGE_CHILDREN)
    options.output.mkdir(parents=True,exist_ok=False)
    valid,invalid=cases()
    plan=[dict(label=label,input=pin(data[0]),weights=pin(data[1]),output_bytes=data[2],status=0)
          for label,data in valid]
    plan += [dict(label=label,input=pin(data[0]),weights=pin(data[1]),output_bytes=data[2],status=status)
             for label,data,status in invalid]
    source_names=("endpoint_codec.py","dot_contract.py","generate_dot_hia.py","dot_native.py","qualify_dot_native.py")
    here=Path(__file__).resolve().parent
    intent=dict(schema="hepta.wsp.alpha48-native-qualification.v1",completed=False,
        profile_sha256=PROFILE_SHA,source_files={name:pin((here/name).read_bytes()) for name in source_names},
        cases=plan,native_call_bounds=[0,len(plan)],actual_model_inputs=False,
        new_Actor_calls=0,new_worlds=0,new_training_gradients=0,
        limits=dict(CPU_soft=90,CPU_hard=100,wall=120,AS_bytes=2*1024**3),
        scope="synthetic native kernel qualification; no formal lease admission yet")
    save(options.output/"INTENT.json",intent)
    resource.setrlimit(resource.RLIMIT_CPU,(90,100))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
    def alarm(signum,frame):raise TimeoutError("native qualification resource budget")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGXCPU,alarm);signal.alarm(120)
    kernel=None;observations=[]
    try:
        kernel=NativeKernel(options.compiler,options.identity,options.build)
        for label,data in valid:
            actual=kernel.invoke(*data);expected=reference(*data)
            assert actual==expected,(label,actual[0],expected[0])
            decoded=decode_output(actual[1])
            assert all(high-low<924 for low,high in decoded["rows"])
            assert decoded["maximum"][1]-decoded["maximum"][0]<924
            if label=="separate-lower-upper-max":
                assert (decoded["lower_argmax"],decoded["upper_argmax"])==(1,0)
            observations.append(dict(label=label,status=0,output=pin(actual[1]),vectors=len(decoded["rows"])))
        for label,data,status in invalid:
            actual=kernel.invoke(*data);expected=reference(*data)
            assert actual==expected==(status,b"\xa5"*data[2]),(label,actual[0],expected[0],status)
            observations.append(dict(label=label,status=status,output=pin(actual[1])))
        intent.update(completed=True,native_calls=kernel.calls,native_call_bounds=[kernel.calls,kernel.calls],
            valid_cases=len(valid),atomic_refusals=len(invalid),valid_vectors=sum(row.get("vectors",0) for row in observations),
            build=kernel.build_identity,native_CPU_seconds=kernel.native_cpu_ns/1e9,native_wall_seconds=kernel.native_wall_ns/1e9)
    except BaseException as error:
        intent.update(error_type=type(error).__name__,error=str(error),confirmed_returned_native_calls=0 if kernel is None else kernel.calls)
    finally:
        signal.alarm(0)
        if kernel is not None:kernel.close()
        children_after=resource.getrusage(resource.RUSAGE_CHILDREN)
        intent.update(observations=observations,CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started,
            child_CPU_seconds=children_after.ru_utime+children_after.ru_stime-children_before.ru_utime-children_before.ru_stime)
        save(options.output/"RESULT.json",intent)
    print(json.dumps({key:value for key,value in intent.items() if key not in ("cases","observations","source_files","build")},sort_keys=True))
    return 0 if intent["completed"] else 1


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for flag in ("compiler","identity","output","build"):parser.add_argument("--"+flag,type=Path,required=True)
    raise SystemExit(main(parser.parse_args()))
