"""Single-prefix use of the read-only dispatcher. No measurement or mutation."""
from readonly import HERE,F,old,table,sha,struct,prepare,decide
from types import MappingProxyType
from typing import NamedTuple
import random,sys
from execute_native import TABLE

MODEL_SHA="3b7d27e295e0563da98755b95e87fba10404cb16ad62fe41c2316765fd22c38d"


def draw(q,bit):
    """Bernoulli comparison in binary, exact for rational q and iid fair bits."""
    if not isinstance(q,F) or not 0<=q<=1:
        raise ValueError("probability required")
    a,b=q.numerator,q.denominator
    if a==b:
        return 1
    while a:
        digit,a=divmod(2*a,b)
        rnd=bit()
        if type(rnd) is not int or rnd not in (0,1):
            raise ValueError("need a bit")
        if digit!=rnd:
            return digit
    return 0


def consume(plan,bit=None):
    """After complete verification, commit once. Incomplete plans remain inert."""
    before=plan["prior"]
    if not plan["required"] or plan["verified"]!=plan["required"]:
        return before
    q=F(plan["q"])
    required=1 if q==0 else 2 if q==1 else 3
    if required!=plan["required"] or any(plan["actions"][y]!=4+y
                                        for y in range(2) if required>>y&1):
        return before
    if bit is None:
        entropy=random.SystemRandom()
        bit=lambda:entropy.getrandbits(1)
    return plan["actions"][draw(q,bit)]


class Dispatcher(NamedTuple):
    """Bind pinned model and reserve bytes to qualified kernels once."""
    ops:object
    model:tuple
    bank:tuple

    @classmethod
    def bind(cls,ops,snapshot,reserve):
        if not __debug__:
            raise RuntimeError("assertions required")
        if sha(snapshot)!=MODEL_SHA or sha(reserve)!=TABLE:
            raise ValueError("unexpected model or reserve")
        w=old.parse(snapshot)
        raw,loc=table(w)
        if raw!=reserve:
            raise ValueError("inconsistent bank")
        return cls(ops,w,(struct.unpack("<127d",raw),MappingProxyType(loc)))

    def evaluate(self,row,exact=True):
        """Trusted observation-tree encoding from the original actor."""
        return decide(self.ops,self.model,self.bank,row,prepare(row),exact)

    def online(self,public,state,budget=5,exact=True,bit=None):
        """Offline E6 harness. Only the public world and the current history enter."""
        if type(budget) is not int or not 1<=budget<=5:
            raise ValueError("unsupported budget")
        if str(HERE.parent/"policy_memory") not in sys.path:
            sys.path.insert(1,str(HERE.parent/"policy_memory"))
        from memory import BASE,CTX,MODEL,action,LABELS,descendants,NONE,np
        pred=BASE.predict(public,state)
        before=action(public,state,pred)
        if before in LABELS:
            return before
        leaves=descendants(public,state,(),None,[])
        encoded=[([NONE]*state["tick"]+[e for a,e in path],int(y),str(cost))
                 for path,y,cost in leaves]
        if (len(encoded)>27 or any(not 0<=fee<=1 or sum(e!=NONE for a,e in path)>3
                                   for path,y,fee in leaves)):
            return before
        tables=[(np.array([[r,1-r],[1-r,r]])@np.array(MODEL["confusion"])).tolist()
                for r in public["reliability"]]
        x=[*CTX.public_features(public,state),*pred["mass"],*pred["bank"]]
        row=dict(case="current",x=list(map(float,x)),legal=CTX.legal(public,state),
                 f=public["failure_probability"],tables=tables,leaves=encoded,
                 budget=budget,invert=-1)
        plan=self.evaluate(row,exact)
        return consume(plan,bit) if before==plan["prior"] else before
