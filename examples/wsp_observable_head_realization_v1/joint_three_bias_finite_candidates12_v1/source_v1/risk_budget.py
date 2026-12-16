"""Counter adapter only; original legacy_risk evaluator bytes stay unchanged."""
from common import need
from limits import MAX_RISK_PASSES,MAX_RISK_TERMS
class RiskCounter:
    def __init__(self,global_cost):
        self.g=global_cost;self.local={"risk_distribution_passes":0,"risk_mixture_terms":0}
    def __getitem__(self,k):return self.local[k]
    def __setitem__(self,k,v):
        need(k in self.local and type(v) is int and v==self.local[k]+1,"unit original risk ledger increment")
        self.g[k]=self.g.get(k,0)+1
        cap=MAX_RISK_PASSES if k=="risk_distribution_passes" else MAX_RISK_TERMS
        need(self.g[k]<=cap,"fixed complete-attempt risk operation cap")
        self.local[k]=v
