"""Public integer interface with an independent host commitment to support identity."""
from core import require,encode,check,inputs,valid,sha,pack
from dataclasses import dataclass
import json


@dataclass(frozen=True)
class Seal:
    context:str
    count_a:int
    count_b:int
    eligible:int
    digest:str


def issue(context,old,new,eligible):
    require(isinstance(context,str) and len(context)==64 and type(eligible) is int and eligible in (0,1),'context')
    data=pack([context,eligible,encode(old),encode(new)])
    return Seal(context,len(old),len(new),eligible,sha(data)),data


def validate(ops,seal,data):
    require(type(seal) is Seal and type(data) is bytes and 0<len(data)<=8192,'envelope')
    key,eligible,a,b=json.loads(data)
    require(key==seal.context and eligible==seal.eligible,'wrong source')
    require(isinstance(a,list) and isinstance(b,list) and len(a)<=54 and len(b)<=54,'length')
    # Check the observed streams against externally committed support sizes.
    # A zero-mass encoded atom is still part of the original TV domain.
    valid(ops.cover(seal.count_a,seal.count_b,inputs(ops,a),inputs(ops,b)))
    require(sha(data)==seal.digest,'payload')
    return check(ops,a,b,eligible)
