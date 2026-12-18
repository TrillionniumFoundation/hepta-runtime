"""Full saved-row exact arithmetic checks, using only Python integers.

This file does not evaluate an Actor or choose weights. The old BLAS reduction
tree is not assumed: each old encoded result is checked against the exact sum.
"""
import math,struct
from io_support import need
from fp_word_oracle import decode,add,mul,widen
from phase2_codec import finite64,first_legal

DEN=(1<<53)-100

def dyadic(word,bits=64):
    kind,sign,mant,power=decode(word,bits)
    need(kind=='finite','finite exact dyadic')
    return (-mant if sign else mant),power

def ratio_update(best,n,d):
    need(n>=0 and d>=0,'nonnegative error and absolute sum')
    if d==0:need(n==0,'zero dot has zero error');return best
    return (n,d) if n*best[1]>best[0]*d else best

def ratio_json(value):
    n,d=value;g=math.gcd(n,d)
    return {'numerator':str(n//g),'denominator':str(d//g)}

def sequential_widened(weights,bias,hidden):
    # Parameter widening is exact, state-independent, and hoisted once per world.
    # Every state still gets all48 separately rounded products,48 additions and
    # the distinct final bias addition. No state result is cached or sampled.
    acc=0
    for weight,value in zip(weights,hidden):acc=add(acc,mul(weight,value))
    return add(acc,bias)

def one_score(weight_dyadics,hidden_dyadics,old_word,new_word):
    terms=[(a*b,pa+pb) for (a,pa),(b,pb) in zip(weight_dyadics,hidden_dyadics) if a and b]
    base=min((power for _,power in terms),default=0)
    on,op=dyadic(old_word);nn,np=dyadic(new_word)
    base=min(base,op if on else base,np if nn else base)
    exact=sum(number<<(power-base) for number,power in terms)
    absolute=sum(abs(number)<<(power-base) for number,power in terms)
    oi=on<<(op-base) if on else 0;ni=nn<<(np-base) if nn else 0
    old_error=abs(oi-exact);new_error=abs(ni-exact);difference=abs(ni-oi)
    return {'old_pass':old_error*DEN<=100*absolute,'new_pass':new_error*DEN<=100*absolute,
        'difference_pass':difference*DEN<=200*absolute,
        'old_ratio':(old_error,absolute),'new_ratio':(new_error,absolute),'difference_ratio':(difference,absolute)}

def verify_world(head,old,new,actions,n):
    need(len(head)==1240+424*n and len(old)==len(new)==48+56*n and len(actions)==n,'complete row extents')
    need(new[:48]==old[:48],'unchanged argmax wire metadata')
    weights=struct.unpack_from('<147Q',head,64)
    decoded=[dyadic(w,32) for w in weights]
    widened=[widen(w) for w in weights]
    maxima={k:(0,1) for k in ('old','new','difference')}
    record={'states':n,'head_scores':3*n,'real_dot_products':147*n,'oracle_products':144*n,
        'oracle_additions':147*n,'hoisted_reference_F32_widenings':147,
        'sequential_word_mismatches':0,'old_gamma100_violations':0,'new_gamma100_violations':0,
        'difference_2gamma100_violations':0,'fixed_word_mismatches':0,'mask_mismatches':0,
        'saved_action_mismatches':0,'old_new_score_word_differences':0,'old_new_score_real_differences':0}
    failures=[]
    for i in range(n):
        h=struct.unpack_from('<49Q',head,1240+424*i)
        hd=[dyadic(x) for x in h]
        oldrow=struct.unpack_from('<7Q',old,48+56*i);newrow=struct.unpack_from('<7Q',new,48+56*i)
        need(all(finite64(x) for x in newrow[1:]),'all new scores finite')
        mask_pass=newrow[0]==oldrow[0];fixed_pass=all(newrow[k]==oldrow[k] for k in (1,5,6))
        record['mask_mismatches']+=not mask_pass;record['fixed_word_mismatches']+=not fixed_pass
        action_pass=first_legal(newrow[1:],newrow[0])==actions[i]
        record['saved_action_mismatches']+=not action_pass
        for a in range(3):
            exact_sequential=sequential_widened(widened[49*a:49*a+48],widened[49*a+48],h[:48])
            ow,nw=oldrow[a+2],newrow[a+2]
            sequential_pass=exact_sequential==nw
            result=one_score(decoded[49*a:49*(a+1)],hd,ow,nw)
            record['sequential_word_mismatches']+=not sequential_pass
            record['old_gamma100_violations']+=not result['old_pass']
            record['new_gamma100_violations']+=not result['new_pass']
            record['difference_2gamma100_violations']+=not result['difference_pass']
            record['old_new_score_word_differences']+=ow!=nw
            record['old_new_score_real_differences']+=result['difference_ratio'][0]!=0
            for key in maxima:maxima[key]=ratio_update(maxima[key],*result[key+'_ratio'])
            if not (sequential_pass and result['old_pass'] and result['new_pass'] and result['difference_pass']):
                failures.append({'state':i,'Q_channel':a+1,'sequential_pass':sequential_pass,
                    **{k:result[k] for k in ('old_pass','new_pass','difference_pass')}})
        if not (mask_pass and fixed_pass and action_pass):
            failures.append({'state':i,'mask_pass':mask_pass,'fixed_pass':fixed_pass,'action_pass':action_pass})
    failed_keys=('sequential_word_mismatches','old_gamma100_violations','new_gamma100_violations',
        'difference_2gamma100_violations','fixed_word_mismatches','mask_mismatches','saved_action_mismatches')
    record['passed']=all(record[k]==0 for k in failed_keys)
    record['maximum_error_over_sum_abs']={k:ratio_json(v) for k,v in maxima.items()}
    record['failures']=failures
    return record,maxima
