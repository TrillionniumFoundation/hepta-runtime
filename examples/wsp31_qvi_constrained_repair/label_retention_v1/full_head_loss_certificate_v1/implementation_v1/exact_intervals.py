"""Fixed rational enclosures. No platform exp/log or adaptive precision."""
from fractions import Fraction as F
from common import need,checked,record,NumericUnresolved

EXP_BITS=256
CUT_BITS=192
TAYLOR_N=64
MAX_SQUARINGS=16
EXP_SCALE=1<<EXP_BITS
CUT_SCALE=1<<CUT_BITS

def dyadic_floor(x,bits):
    x=checked(x);scale=1<<bits
    return checked(F((x.numerator*scale)//x.denominator,scale))

def dyadic_ceil(x,bits):
    x=checked(x);scale=1<<bits
    return checked(F(-((-x.numerator*scale)//x.denominator),scale))

def outward_unit(lo,hi,budget):
    need(F(0)<=lo<=hi,"Positive interval order")
    lower=dyadic_floor(lo,EXP_BITS);upper=dyadic_ceil(hi,EXP_BITS)
    budget.add("outward_roundings",2)
    lower=max(F(0),lower);upper=min(F(1),upper)
    need(F(0)<=lower<=upper<=F(1),"Outward exp intersection")
    return lower,upper

def exp_negative(x,budget):
    budget.add("exp_calls")
    x=checked(x);need(x<=0,"Only nonpositive exponential arguments")
    if x==0:
        budget.add("exp_zero");budget.add("exp_completed")
        return F(1),F(1),0
    r=checked(-x);m=0
    while r>1:
        if m>=MAX_SQUARINGS:raise NumericUnresolved("FIXED_EXP_RANGE_LIMIT")
        r=checked(r/2);m+=1;budget.add("range_halvings")
    term=F(1);total=F(1);budget.add("taylor_terms")
    for k in range(1,TAYLOR_N+1):
        term=checked(checked(term*r)/k)
        total=checked(total+term);budget.add("taylor_terms")
    next_term=checked(checked(term*r)/(TAYLOR_N+1))
    ratio=checked(r/(TAYLOR_N+2));need(0<=ratio<1,"Taylor tail ratio")
    tail=checked(next_term/checked(1-ratio));budget.add("tail_bounds")
    upper_positive=checked(total+tail)
    need(1<=total<=upper_positive,"Positive Taylor enclosure")
    # S <= exp(r) <= S+tail. Reciprocal reverses the positive endpoints.
    lo,hi=outward_unit(checked(1/upper_positive),checked(1/total),budget)
    for unused in range(m):
        lo,hi=outward_unit(checked(lo*lo),checked(hi*hi),budget)
        budget.add("outward_squares")
    budget.add("exp_completed")
    return lo,hi,m

def interval_multiply(a,b):
    products=[checked(x*y) for x in a for y in b]
    return min(products),max(products)

def probabilities(exponentials):
    need(len(exponentials)==10,"Probability dimension")
    need(all(F(0)<=lo<=hi<=F(1) for lo,hi in exponentials),"Exponential enclosure range")
    denominator_lo=checked(sum((lo for lo,hi in exponentials),F(0)))
    denominator_hi=checked(sum((hi for lo,hi in exponentials),F(0)))
    need(1<=denominator_lo<=denominator_hi<=10,"Maximum-shift denominator")
    result=[]
    for lo,hi in exponentials:
        lower=max(F(0),checked(lo/denominator_hi))
        upper=min(F(1),checked(hi/denominator_lo))
        need(0<=lower<=upper<=1,"Probability enclosure")
        result.append((lower,upper))
    return result

def fresh_exponentials(logits,budget):
    need(len(logits)==10,"Logit dimension")
    maximum=max(logits);out=[];squarings=[]
    for z in logits:
        lo,hi,m=exp_negative(checked(z-maximum),budget)
        out.append((lo,hi));squarings.append(m)
    return out,squarings

def class_CE_intervals(p,y):
    need(len(p)==10 and type(y) is int and 0<=y<10,"CE class/label dimensions")
    return [(checked(lo-int(j==y)),checked(hi-int(j==y))) for j,(lo,hi) in enumerate(p)]

def class_Brier_intervals(p,y):
    need(len(p)==10 and type(y) is int and 0<=y<10,"Brier class/label dimensions")
    # All intervals enclose nonnegative probabilities from one softmax simplex.
    square_lo=checked(sum((checked(lo*lo) for lo,hi in p),F(0)))
    square_hi=min(F(1),checked(sum((checked(hi*hi) for lo,hi in p),F(0))))
    need(0<=square_lo<=square_hi<=1,"Probability-square enclosure")
    aggregate=(checked(square_lo-p[y][1]),checked(square_hi-p[y][0]))
    result=[]
    for j,(lo,hi) in enumerate(p):
        centered=(checked(lo-int(j==y)-aggregate[1]),checked(hi-int(j==y)-aggregate[0]))
        lower,upper=interval_multiply((lo,hi),centered)
        result.append((checked(2*lower),checked(2*upper)))
    return result

def quantized_cut(class_intervals,feature,radius=F(1)):
    need(len(class_intervals)==10 and len(feature)==9 and radius==1,"Fixed cut dimensions/radius")
    coefficients=[];error=F(0)
    for lo,hi in class_intervals:
        need(lo<=hi,"Gradient interval order")
        coefficient=dyadic_floor(checked((lo+hi)/2),CUT_BITS)
        distance=max(abs(checked(lo-coefficient)),abs(checked(hi-coefficient)))
        coefficients.append(coefficient);error=checked(error+distance)
    feature_l1=checked(sum(map(abs,feature),F(0)))
    exact_error=checked(checked(radius*feature_l1)*error)
    rhs=dyadic_ceil(exact_error,CUT_BITS)
    need(0<=exact_error<=rhs,"Outer RHS must be upward")
    # Signed features need no sign assumption: sum |phi_k| bounds every head coefficient error.
    return {"class_coefficients":coefficients,"rhs":rhs,"class_error_l1":error,
            "original_error_bound":exact_error,"feature_l1":feature_l1}

def cut_record(cut):
    numerators=[]
    for value in cut["class_coefficients"]:
        scaled=checked(value*CUT_SCALE);need(scaled.denominator==1,"Cut dyadic representation")
        numerators.append(str(scaled.numerator))
    rhs=checked(cut["rhs"]*CUT_SCALE);need(rhs.denominator==1,"RHS dyadic representation")
    return {"class_dyadic_numerators":numerators,"dyadic_precision_bits":CUT_BITS,
            "rhs_dyadic_numerator":str(rhs.numerator),
            "class_error_l1":record(cut["class_error_l1"]),
            "original_error_bound":record(cut["original_error_bound"])}

def exponential_record(intervals,squarings=None):
    result=[]
    for j,(lo,hi) in enumerate(intervals):
        a=checked(lo*EXP_SCALE);b=checked(hi*EXP_SCALE)
        need(a.denominator==b.denominator==1,"Exponential endpoints must be dyadic")
        item={"class_index":j,"lower_numerator":str(a.numerator),"upper_numerator":str(b.numerator)}
        if squarings is not None:item["range_squarings"]=squarings[j]
        result.append(item)
    return result
