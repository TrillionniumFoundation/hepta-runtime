"""Capture returned original representation once; return the identical arrays."""
import hashlib
from common import need
from limits import PUBLIC_DIM,MASS_DIM,BANK_DIM,INPUT_DIM,TOTAL_STATES

class RepresentTap:
    def __init__(self,np,actor,cost):
        self.np=np;self.actor=actor;self.cost=cost
        self.original=actor.represent;self.expected=None;self.calls=0
        self.snapshot=None;self.last=None
        actor.represent=self.call
    def begin(self,public,state,world,index):
        need(self.expected is None,"previous representation tap closed")
        self.expected=(public,state,world,index);self.calls=0;self.snapshot=None
    def call(self,public,state):
        need(self.expected is not None,"no out-of-predict representation call")
        ep,es,world,index=self.expected
        need(public is ep and state is es and self.calls==0,
             "one represent call on the original input objects")
        self.calls+=1;self.cost["original_represent_started"]+=1
        need(self.cost["original_represent_started"]<=TOTAL_STATES,"represent call cap")
        got=self.original(public,state)
        self.cost["original_represent_returned"]+=1
        need(type(got) is tuple and len(got)==3,"original represent tuple")
        mass,bank,pub=got
        for arr,size in ((pub,PUBLIC_DIM),(mass,MASS_DIM),(bank,BANK_DIM)):
            need(isinstance(arr,self.np.ndarray) and arr.dtype==self.np.dtype("float64")
                 and arr.shape==(size,) and self.np.isfinite(arr).all(),
                 "finite original F64 representation shape")
        # No replacement array is passed to predict, no second representation,
        # no synthetic features, and no extra matrix multiplication.
        pb=pub.tobytes(order="C");mb=mass.tobytes(order="C");bb=bank.tobytes(order="C")
        raw=pb+mb+bb
        need(len(raw)==8*INPUT_DIM,"one original x85 word record")
        self.snapshot={"x85":raw,"mass_bank":mb+bb,"mass":mb,"bank":bb,
                       "public":pb,"world":world,"index":index}
        self.last=self.snapshot
        self.cost["representation_snapshots"]+=1
        return got
    def end(self,result):
        need(self.expected is not None and self.calls==1 and self.snapshot is not None,
             "exactly one completed original representation per predict")
        m=self.np.asarray(result["mass"],dtype="<f8")
        b=self.np.asarray(result["bank"],dtype="<f8")
        need(m.shape==(MASS_DIM,) and b.shape==(BANK_DIM,)
             and self.np.isfinite(m).all() and self.np.isfinite(b).all(),
             "complete finite returned mass/bank")
        need(m.tobytes()==self.snapshot["mass"] and b.tobytes()==self.snapshot["bank"],
             "captured representation equals actual returned words")
        got=self.snapshot;self.expected=None;self.snapshot=None
        self.cost["capture_returned_representation_word_gates"]+=1
        return got
    def close(self):
        need(self.expected is None,"no incomplete predict at close")
        self.actor.represent=self.original
