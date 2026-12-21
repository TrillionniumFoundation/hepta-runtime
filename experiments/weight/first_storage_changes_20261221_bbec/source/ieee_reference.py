"""Independent integer/Fraction nearest-even reference; no floating arithmetic."""
from fractions import Fraction as F
import time
from common import need

FORMATS={32:(24,8,127,-126,127),64:(53,11,1023,-1022,1023)}

def exact_word(word,width,count):
    p,eb,bias,emin,emax=FORMATS[width]
    need(type(word) is int and 0<=word<(1<<width),'finite-width unsigned word')
    exponent=(word>>(p-1))&((1<<eb)-1)
    fraction=word&((1<<(p-1))-1)
    need(exponent!=(1<<eb)-1,'reference input finite')
    count['reference_word_to_Fraction_'+str(width)]+=1
    if exponent:
        mantissa=(1<<(p-1))+fraction;shift=exponent-bias-(p-1)
    else:
        mantissa=fraction;shift=emin-(p-1)
    value=F(mantissa<<shift) if shift>=0 else F(mantissa,1<<(-shift))
    return -value if word>>(width-1) else value

def round_word(value,width,count,zero_sign=0):
    """Correctly round an exact rational, retaining an explicitly supplied zero sign."""
    need(isinstance(value,F) and zero_sign in (0,1),'exact rational and zero sign')
    p,eb,bias,emin,emax=FORMATS[width]
    count['reference_RNE_'+str(width)]+=1
    if value==0:
        return zero_sign<<(width-1)
    sign=int(value<0);value=abs(value);n,d=value.numerator,value.denominator
    exponent=n.bit_length()-d.bit_length()
    if (n<d<<exponent) if exponent>=0 else (n<<(-exponent)<d):
        exponent-=1
    scaled_exponent=max(exponent,emin)
    shift=scaled_exponent-(p-1)
    if shift>=0:d<<=shift
    else:n<<=-shift
    quotient,remainder=divmod(n,d)
    count['reference_integer_divmod']+=1
    twice=remainder*2
    if twice>d or (twice==d and quotient&1):quotient+=1
    if quotient==0:return sign<<(width-1)
    if quotient==(1<<p):
        quotient>>=1;scaled_exponent+=1
    need(scaled_exponent<=emax,'reference finite result, no overflow')
    if quotient<(1<<(p-1)):
        need(scaled_exponent==emin,'subnormal significand')
        exponent_word=0;fraction=quotient
    else:
        exponent_word=scaled_exponent+bias;fraction=quotient-(1<<(p-1))
    return (sign<<(width-1))|(exponent_word<<(p-1))|fraction

class ReferencePath:
    def __init__(self,e32,c32,count,budget):
        cpu=time.process_time();wall=time.monotonic()
        need(len(e32)==len(c32) and 1<=len(e32)<=147,'reference dimensions')
        self.e32=tuple(e32);self.c32=tuple(c32);self.count=count;self.budget=budget
        self.e=[exact_word(w,32,count) for w in e32]
        c=[exact_word(w,32,count) for w in c32]
        self.d64=[]
        for j,(x,y) in enumerate(zip(self.e,c)):
            zero_sign=int(x==y==0 and bool(c32[j]>>31) and not bool(e32[j]>>31))
            count['reference_direction_exact_subtractions']+=1
            self.d64.append(round_word(y-x,64,count,zero_sign))
        self.d=[exact_word(w,64,count) for w in self.d64]
        self.times={'direction_CPU_seconds':time.process_time()-cpu,
                    'direction_wall_seconds':time.monotonic()-wall,
                    'endpoint_CPU_seconds':0.0,'endpoint_wall_seconds':0.0}

    def full(self,alpha_word):
        cpu=time.process_time();wall=time.monotonic()
        try:return self._full(alpha_word)
        finally:
            self.times['endpoint_CPU_seconds']+=time.process_time()-cpu
            self.times['endpoint_wall_seconds']+=time.monotonic()-wall

    def _full(self,alpha_word):
        self.budget();self.count['reference_endpoint_queries']+=1
        if alpha_word==0:
            self.count['reference_alpha_zero_copied_words']+=len(self.e32)
            return self.e32
        alpha=exact_word(alpha_word,64,self.count)
        need(0<alpha<=1,'positive reference alpha in unit interval')
        out=[]
        for j,(x,d) in enumerate(zip(self.e,self.d)):
            self.count['reference_endpoint_coordinate_paths']+=1
            self.count['reference_exact_products']+=1
            product_word=round_word(alpha*d,64,self.count,self.d64[j]>>63)
            product=exact_word(product_word,64,self.count)
            self.count['reference_exact_additions']+=1
            zero_sign=int(x==product==0 and bool(self.e32[j]>>31) and bool(product_word>>63))
            total_word=round_word(x+product,64,self.count,zero_sign)
            total=exact_word(total_word,64,self.count)
            out.append(round_word(total,32,self.count,total_word>>63))
        return tuple(out)
