"""A small in-memory host for independent budgets and delayed observations."""
from fractions import Fraction as F
from dataclasses import dataclass
import math
from mixture import U,require,certify,integer


def remaining(maximum,floor,spent,product):
    """product is the normalized product of all reserved or settled ratio factors."""
    require(product>0,'nonpositive product')
    b=None if maximum is None else math.floor(F(maximum)*U)-integer(spent)
    r=None if floor is None else math.ceil(F(floor)*U/F(product))
    require((b is None or b>=0) and (r is None or 0<r<=U),'ledger overdrawn')
    return b,r


@dataclass(frozen=True)
class Charge:
    direction:object
    k:int
    debit:int
    factor:int
    issued:int


class Account:
    """No persistence or clock service. Caller supplies monotonic integer event times."""
    def __init__(self,planner,brier,minimum):
        self.planner=planner
        self.brier=F(brier) if brier is not None else None
        self.minimum=F(minimum) if minimum is not None else None
        require(self.brier is None or self.brier>=0,'Brier cap')
        require(self.minimum is None or 0<self.minimum<=1,'product floor')
        self.time=None
        self.spent=0
        self.product=F(1)
        self.open={}
        self.keys=set()

    def limits(self):
        return remaining(self.brier,self.minimum,self.spent,self.product)

    def issue(self,key,t,direction):
        t=integer(t)
        require(self.time is None or t>=self.time,'clock regression')
        require(key not in self.keys,'key reused')
        b,r=self.limits()
        k=self.planner.choose(direction,b,r)
        certify(direction,b,r,k)
        cost,ratio=direction.quote(k)
        item=Charge(direction,k,cost,ratio,t)
        total=self.spent+cost
        product=self.product*F(ratio,U)
        remaining(self.brier,self.minimum,total,product)
        self.keys.add(key)
        self.open[key]=item
        self.spent,self.product,self.time=total,product,t
        return item

    def settle(self,key,t,visible,label):
        t,visible=integer(t),integer(visible)
        require(key in self.open,'missing reservation')
        item=self.open[key]
        require(self.time<=t and item.issued<=visible<t,'not yet available')
        actual,gain=item.direction.quote(item.k,label)
        require(actual<=item.debit and gain>=item.factor>0,'uncovered outcome')
        total=self.spent+actual-item.debit
        product=self.product*F(gain,item.factor)
        remaining(self.brier,self.minimum,total,product)
        del self.open[key]
        self.spent,self.product,self.time=total,product,t
        return actual,gain
