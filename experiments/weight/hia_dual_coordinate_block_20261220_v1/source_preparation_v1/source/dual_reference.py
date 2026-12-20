"""Independent integer IEEE reference for the exact specified rounded algorithm.

No host float, native call, matrix optimizer, or execution on module import.
Reciprocal uses a direct arbitrary-precision rational quotient, independently
of the target's 53-round mantissa algorithm and exponent-field scaling.
"""
from dual_layout import *
from dual_codec import preflight, finite, nonnegative, encode_words
from fp_word_oracle import add, mul, decode, round64

def real_less(a,b):
    ka,sa,ma,pa=decode(a);kb,sb,mb,pb=decode(b)
    if ka!="finite" or kb!="finite":
        raise ValueError("finite comparison")
    p=min(pa,pb)
    ia=(-ma if sa else ma)<<(pa-p)
    ib=(-mb if sb else mb)<<(pb-p)
    return ia<ib

def positive_reciprocal(word):
    kind,sign,mant,power=decode(word)
    if kind!="finite" or sign or not mant:
        raise ValueError("positive finite denominator")
    numerator,denominator=(1,mant<<power) if power>=0 else (1<<(-power),mant)
    e=numerator.bit_length()-denominator.bit_length()
    below=numerator<(denominator<<e) if e>=0 else (numerator<<(-e))<denominator
    if below:e-=1
    unit=max(e-52,-1074)
    a,b=(numerator,denominator<<unit) if unit>=0 else (numerator<<(-unit),denominator)
    q,r=divmod(a,b)
    q+=int(2*r>b or (2*r==b and q&1))
    return round64(q,unit)

def canonical_zero(word):
    return 0 if (word&MAG)==0 else word

def reference(raw,expected,output_bytes,fill=0xa5):
    if type(fill) is not int or not 0<=fill<=255:
        raise ValueError("one sentinel byte")
    status,data=preflight(raw,expected,output_bytes)
    if status:
        return status,bytes([fill])*output_bytes
    h=data["header"];d=h["dimension"];m=h["total_rows"];n=h["block_rows"]
    first=h["first_row"];sweep=h["sweep_index"];K=h["sweep_count"]
    x=list(data["x"]);lam=list(data["lambda"]);scratch=[0]*d;traces=[[0]*16 for _ in range(n)]
    out_header=[OUT_MAGIC,VERSION,0,0,d,m,n,first,sweep,K,h["completed_before"],0,0,first,sweep,U64_MAX]
    return_code=0
    for row_index,row in enumerate(data["rows"]):
        global_row=first+row_index
        trace=traces[row_index]
        trace[0]=global_row;trace[1]=row_index;trace[10]=lam[global_row];trace[11]=lam[global_row]
        trace[12]=U64_MAX
        out_header[12]=row_index+1
        dot=q=0;failure=None
        for j,a in enumerate(row[:-1]):
            product=mul(a,x[j])
            if not finite(product):failure=(1,j,product);break
            nextdot=add(dot,product)
            if not finite(nextdot):failure=(2,j,nextdot);break
            q=add(q,mul(a,a));dot=nextdot
        if failure is None:
            trace[4]=dot;trace[5]=q
            if (q&MAG)==0:
                if nonnegative(row[-1]):
                    lam[global_row]=0;trace[2]=2;trace[11]=0
                else:
                    trace[2]=3;return_code=10
            else:
                q_upper=0x4048800000000000 if d==49 else 0x4062600000000000
                if not ONE<=q<=q_upper:
                    failure=(8,U64_MAX,q)
                else:
                    inverse=positive_reciprocal(q);trace[6]=inverse
                    residual=add(dot,row[-1]^SIGN)
                    if not finite(residual):
                        failure=(3,U64_MAX,residual)
                    else:
                        trace[7]=residual
                        ratio=mul(residual,inverse)
                        if not finite(ratio):
                            failure=(4,U64_MAX,ratio)
                        else:
                            trace[8]=ratio
                            lower=lam[global_row]^SIGN
                            step=canonical_zero(lower if real_less(ratio,lower) else ratio)
                            nextlambda=canonical_zero(add(lam[global_row],step))
                            trace[9]=step
                            if not finite(nextlambda) or not nonnegative(nextlambda):
                                failure=(5,U64_MAX,nextlambda)
                            else:
                                for j,a in enumerate(row[:-1]):
                                    delta=mul(step,a)
                                    if not finite(delta):failure=(6,j,delta);break
                                    newx=add(x[j],delta^SIGN)
                                    if not finite(newx):failure=(7,j,newx);break
                                    scratch[j]=newx
                                if failure is None:
                                    x[:]=scratch;lam[global_row]=nextlambda
                                    trace[11]=nextlambda;trace[2]=1
        if failure is not None:
            stage,component,value=failure
            trace[2]=4;trace[3]=stage;trace[12]=component;trace[13]=value
            return_code=11
        if return_code:
            out_header[2]=return_code;out_header[3]=trace[3];out_header[15]=global_row
            break
        committed=row_index+1
        cursor=first+committed
        out_header[11]=committed
        out_header[13]=0 if cursor==m else cursor
        out_header[14]=sweep+1 if cursor==m else sweep
    output=encode_words(out_header)+raw[128:384]+encode_words(x+lam+scratch+[v for t in traces for v in t])
    assert len(output)==output_bytes
    return return_code,output

