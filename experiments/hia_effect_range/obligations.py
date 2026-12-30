# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prove local arithmetic side conditions. Exact parent binding stays mandatory."""
import z3 as z
from pins import require
from proposal import ONES


def prove(result,name,statement,expected=z.unsat):
    solver = z.Solver()
    solver.set(timeout=7000)
    solver.add(z.Not(statement))
    status = solver.check()
    require(status==expected,name+" "+str(status))
    result[name] = str(status)


def grouped_width(core):
    """Read the proposed HIA operations, encode every arithmetic step up to the digit sum."""
    result = {}
    fn = core.as_dict()["functions"][0]
    node, = [b for b in fn["blocks"] if b["id"]=="scanword"]
    word = z.BitVec("input",64)
    env = {"scan_index":z.BitVec("i",64),"scan_size":z.BitVec("length",64)}
    for op in node["ops"]:
        output = op["out"][0]["name"]
        code,args = op["op"],op["args"]
        if code=="const":
            value = z.BitVecVal(op["attrs"]["value"],64)
        elif code=="int.cast":
            require(op["attrs"]=={"mode":"wrap"},"cast")
            value = env[args[0]]
        elif code=="buffer.load.u64.le":
            require(args==["scan_source","position"],"word source")
            value = word
        else:
            x = env[args[0]]
            if code=="bit.not":
                value = ~x
            else:
                y = env[args[1]]
                if code=="int.shr.checked":
                    require(z.is_bv_value(y) and y.as_long()<64,"defined shift")
                    value = z.LShR(x,y)
                else:
                    value = {"bit.and":x&y,"bit.or":x|y,"bit.xor":x^y,"int.add.wrap":x+y,
                             "int.sub.wrap":x-y,"int.mul.wrap":x*y}[code]
        env[output] = value
    for k in range(8):
        byte = z.Extract(8*k+7,8*k,word)
        short = z.Or(*(byte==x for x in (34,92,8,9,10,12,13)))
        expected = z.If(short,z.BitVecVal(2,8),z.If(z.ULT(byte,32),z.BitVecVal(6,8),z.BitVecVal(1,8)))
        actual = z.Extract(8*k+7,8*k,env["digits"])
        prove(result,"lane"+str(k),actual==expected)
    require(z.eq(env["prefixes"],env["digits"]*ONES)
            and z.eq(env["delta"],z.LShR(env["prefixes"],56))
            and z.eq(env["nextindex"],env["scan_index"]+8)
            and z.eq(env["nextsize"],env["scan_size"]+env["delta"]),"reduction shape")
    # Base-256 multiplication by 0x0101... computes prefix sums without a carry out
    # of any low lane. Compute in unbounded integers, then truncate once modulo 2^64.
    digits = [z.Int("d"+str(k)) for k in range(8)]
    valid = z.And(*(z.And(1<=x,x<=6) for x in digits))
    prefixes = [sum(digits[:k+1]) for k in range(8)]
    encode = lambda xs:sum(x*256**k for k,x in enumerate(xs))
    upper = sum(sum(digits[k+1:])*256**k for k in range(7))
    prove(result,"carry_free",z.Implies(valid,z.And(
        encode(digits)*ONES==encode(prefixes)+upper*(1<<64),
        encode(prefixes[:7])<256**7,prefixes[-1]<=48,prefixes[-1]>=8)))
    n,i,total = z.Ints("n i total")
    domain = z.And(0<=i,i<=n,n<=65536,n-i>=8,79<=total,total<=65536-48,valid)
    prove(result,"first_limit_failure",z.Implies(domain,z.And(i+8<=n,total+sum(digits)<=65536)))
    prove(result,"reject_missing_slack",z.Implies(z.And(valid,total==65535),total+sum(digits)<=65536),z.sat)
    return result


def ranges():
    result = {}
    n,p,cap,flag,offset = z.Ints("n p cap flag offset")
    m = n-24
    start = 32+26*flag
    valid = z.And(n>=24,n<2**28,0<=flag,flag<=1,start+m+1<=cap,cap<2**64)
    prove(result,"header_words",z.Implies(valid,z.And(24<=n,32<=cap,start+m<cap)))
    prove(result,"prefix_words",z.Implies(z.And(valid,flag==1),32+26<=cap))
    prove(result,"suffix_words",z.Implies(z.And(p>=59,p+20<=cap,cap<2**64),
                                         z.And(59<=cap,p+16<=cap,p+19<2**64)))
    # Eight ascending byte stores can become one word store only when all eight fit.
    prove(result,"reject_partial_writes",z.Implies(z.And(0<=offset,offset<cap),offset+8<=cap),z.sat)
    # Each small disjoint copy consumes each selected fragment once, in increasing order.
    lengths = [sum(size for size in (32,16,8,4,2,1) if n&size) for n in range(64)]
    require(lengths==list(range(64)),"fragment partition")
    result["checked_fragment_lengths"] = len(lengths)
    return result
