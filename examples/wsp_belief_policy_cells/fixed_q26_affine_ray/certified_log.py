"""Outward rational log bounds with integer arithmetic; no libm."""
from fractions import Fraction as F

class Unresolved(Exception):
    pass

def ceildiv(a,b):
    if a<0 or b<=0:raise ValueError('nonnegative outward division')
    return (a+b-1)//b

class LogBounds:
    def __init__(self,bits,terms,cost,term_limit):
        if bits<8 or terms<1:raise ValueError('positive precision')
        self.bits,self.terms,self.cost,self.limit=bits,terms,cost,term_limit
        self.scale=1<<bits;self.cache={};self.log_two=None

    def _log_from_t(self,t):
        t=F(t)
        if not 0<=t<=F(1,3):raise ValueError('reduced logarithm domain')
        if t==0:return F(0),F(0)
        q=self.scale;lo=t.numerator*q//t.denominator;hi=ceildiv(t.numerator*q,t.denominator)
        lo2=lo*lo//q;hi2=ceildiv(hi*hi,q)
        if not 0<=lo2<=hi2<q:raise ValueError('bounded square')
        power_lo,power_hi=lo,hi;sum_lo=sum_hi=0
        for k in range(self.terms):
            if self.cost['log_series_terms']>=self.limit:raise Unresolved('log series term budget')
            self.cost['log_series_terms']+=1
            odd=2*k+1
            sum_lo+=power_lo//odd;sum_hi+=ceildiv(power_hi,odd)
            power_lo=power_lo*lo2//q;power_hi=ceildiv(power_hi*hi2,q)
        tail_hi=ceildiv(power_hi*q,(2*self.terms+1)*(q-hi2))
        return F(2*sum_lo,q),F(2*(sum_hi+tail_hi),q)

    def log(self,value):
        value=F(value)
        if value<=0:raise ValueError('positive logarithm argument')
        if value in self.cache:return self.cache[value]
        if value==1:answer=(F(0),F(0))
        elif value<1:
            lo,hi=self.log(1/value);answer=(-hi,-lo)
        else:
            k=value.numerator.bit_length()-value.denominator.bit_length()
            reduced=value/(F(2)**k)
            if reduced<1:k-=1;reduced*=2
            if reduced>=2:k+=1;reduced/=2
            if not 1<=reduced<2 or not 0<=k<=54:raise ValueError('binary64 continuation log range')
            lo,hi=self._log_from_t((reduced-1)/(reduced+1))
            if k:
                if self.log_two is None:self.log_two=self._log_from_t(F(1,3))
                lo+=k*self.log_two[0];hi+=k*self.log_two[1]
            answer=(lo,hi)
        if answer[0]>answer[1]:raise AssertionError('ordered log interval')
        self.cache[value]=answer
        return answer

    def threshold(self,c):
        c=F(c)
        if not 0<c<1:raise ValueError('strict terminal/continuation threshold')
        return self.log((1+c)/(1-c))

    def certificate(self):
        return dict(bits=self.bits,terms=self.terms,
            values=[dict(argument_exact=str(q),lower_exact=str(v[0]),upper_exact=str(v[1]))
                    for q,v in sorted(self.cache.items())])
