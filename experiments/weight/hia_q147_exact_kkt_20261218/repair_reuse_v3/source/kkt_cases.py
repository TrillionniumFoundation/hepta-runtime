"""Fixed new-arithmetic controls; constructors run only inside reviewed qualifier."""
from fractions import Fraction as F
import struct
from kkt_layout import *
from kkt_wire import common, header, row_bytes, signed
from kkt_reference import round_word

ACTIVE=[966,1732,1909,2658]
STRUCTURAL_NEGATIVE_NAMES=[
 'bad_magic','bad_version','bad_mode','reserved_nonzero','short_input','trailing_input',
 'short_output','zero_D','negative_D','D_not_midpoint_grid','wide_Q',
 'negative_zero_Q','negative_lambda','duplicate_active_id','F32_high_word',
 'F32_NaN','F32_infinity','F32_outside_box_scope','H_NaN_last_row','H_infinity',
 'H_outside_unit','H_off_69_grid','bias_not_one','empty_mask','mask_high_bit',
 'winner_out_of_range','winner_masked','same_actions','both_fixed_actions',
 'wrong_last_gid','negative_zero_RHS','fixed_nonfinite_last','fixed_illegal_mask',
 'too_many_rows','overflow_start']
PROOF_NEGATIVE_NAMES=[
 'broken_stationarity_Q','changed_nonnegative_lambda','active_rhs_not_tight',
 'box_lower_excludes_Q','wrong_RN_word','odd_RN_midpoint','negative_zero_for_exact_zero',
 'strict_fixed_tie','last_batch_rhs_too_high']
POSITIVE_NAMES=[
 'core_general','core_wide_carries','core_exact_zero','core_signed_subnormal_half',
 'core_subnormal_odd_midpoint','core_normal_half','core_normal_odd_midpoint',
 'batch_one_signed_zero_H','batch_max1024','batch_final351']
CONTROL_CALLS=len(POSITIVE_NAMES)+len(STRUCTURAL_NEGATIVE_NAMES)+len(PROOF_NEGATIVE_NAMES)

def word64(x):return struct.unpack('<Q',struct.pack('<d',float(x)))[0]

def replace_word(raw,at,value):
    result=bytearray(raw);struct.pack_into('<Q',result,at,value);return bytes(result)

def replace_signed(raw,at,value):
    result=bytearray(raw);result[at:at+SIGNED_BYTES]=signed(value);return bytes(result)

def make_family(variant='general',D=1<<192):
    h=[[F(0)]*49 for _ in range(4)]
    for row in h:row[48]=F(1)
    near=F(1)-F(1,1<<53)
    h[0][0]=near;h[1][1]=-near;h[2][2]=F(1,1<<69);h[3][3]=F(1,2)
    lambdas=[F(i,256) for i in (1,2,3,4)]
    if variant!='general':
        h[0][0]=F(-1)
        mu={'zero':F(0),'sub_half':F(1,1<<150),'sub_odd':F(3,1<<150),
            'normal_half':F(1,2)+F(1,1<<25),'normal_odd':F(1,2)+F(3,1<<25)}[variant]
        lambdas=[mu,F(0),F(0),F(0)]
    pairs=[(1,0),(2,0),(3,0),(1,2)]
    A=[]
    for row,(w,u) in zip(h,pairs):
        coeff=[F(0)]*147
        for a,sign in ((w,1),(u,-1)):
            if 1<=a<=3:
                for j,x in enumerate(row):coeff[(a-1)*49+j]+=sign*x
        A.append(coeff)
    q=[sum((lam*row[j] for lam,row in zip(lambdas,A)),F(0)) for j in range(147)]
    rhs=[sum((x*y for x,y in zip(row,q)),F(0)) for row in A]
    prefix=common(D,q,[0]*147,[round_word(x) for x in q],
                  [0xbf800000]*147,[0x3f800000]*147,lambdas,ACTIVE)
    active_rows=[row_bytes(k,63,w,u,struct.pack('<49d',*map(float,row)),r,D)
                 for k,(w,u),row,r in zip(ACTIVE,pairs,h,rhs)]
    fixed=[]
    options=[(0,4,0,1<<63),(5,4,word64(F(1,4)),word64(F(-1,4))),
             (4,5,word64(F(1,4)),word64(F(-1,4)))]
    for i in range(TOTAL_FIXED):
        w,u,qw,qu=options[i%3];fixed.append(struct.pack('<5Q',49,w,u,qw,qu))
    core=header(1,4,0)+prefix+b''.join(active_rows)+b''.join(fixed)
    def batch(start,count,signed_zero=False):
        rows=[]
        raw_h=bytearray(struct.pack('<49d',*map(float,h[0])))
        if signed_zero:struct.pack_into('<Q',raw_h,47*8,1<<63)
        for gid in range(start,start+count):
            # This positive ABI control is not a new full scientific model.
            rows.append(row_bytes(gid,63,1,0,bytes(raw_h),rhs[0],D))
        return header(2,count,start)+prefix+b''.join(rows)
    return core,batch,D,q,lambdas

def controls():
    general,batch,D,q,lambdas=make_family()
    wide,*_=make_family(D=(1<<1600)-(1<<150))
    zero,*_=make_family('zero')
    subhalf,*_=make_family('sub_half')
    subodd,*_=make_family('sub_odd')
    normalhalf,*_=make_family('normal_half')
    normalodd,*_=make_family('normal_odd')
    one=batch(0,1,True);maximal=batch(0,1024);final=batch(3072,351)
    positives=[general,wide,zero,subhalf,subodd,normalhalf,normalodd,one,maximal,final]
    result=[{'name':n,'input':v,'output_bytes':OUTPUT_BYTES,'pass':True,'structural_refusal':False}
            for n,v in zip(POSITIVE_NAMES,positives)]
    first=COMMON_BYTES;last=COMMON_BYTES+3*ROW_BYTES
    fixed_last=COMMON_BYTES+4*ROW_BYTES+(TOTAL_FIXED-1)*FIXED_ROW_BYTES
    bad={}
    for name,offset,value in [
      ('bad_magic',0,0),('bad_version',8,2),('bad_mode',16,3),('reserved_nonzero',120,1),
      ('negative_D',D_AT+MAG_BYTES,1),('D_not_midpoint_grid',D_AT,1),
      ('wide_Q',Q_AT+25*8,1),('negative_lambda',LAMBDA_AT+MAG_BYTES,1),
      ('duplicate_active_id',ACTIVE_IDS_AT+8,ACTIVE[0]),('F32_high_word',BASE_WORDS_AT,1<<32),
      ('F32_NaN',BASE_WORDS_AT,0x7fc00000),('F32_infinity',BASE_WORDS_AT,0x7f800000),
      ('F32_outside_box_scope',BASE_WORDS_AT,0x40000000),
      ('H_NaN_last_row',last+ROW_H_AT,0x7ff8000000000000),
      ('H_infinity',first+ROW_H_AT,0x7ff0000000000000),
      ('H_outside_unit',first+ROW_H_AT,word64(2)),
      ('H_off_69_grid',first+ROW_H_AT,word64(F(1,1<<70))),
      ('bias_not_one',first+ROW_H_AT+48*8,word64(0)),
      ('empty_mask',first+8,0),('mask_high_bit',first+8,64),
      ('winner_out_of_range',first+16,7),('winner_masked',first+8,1),
      ('same_actions',first+24,1),('wrong_last_gid',last,2659),
      ('fixed_nonfinite_last',fixed_last+24,0x7ff8000000000000),
      ('fixed_illegal_mask',fixed_last,1),('too_many_rows',24,1025),
      ('overflow_start',40,(1<<64)-1)]:
        bad[name]=(replace_word(general,offset,value),OUTPUT_BYTES)
    bad['short_input']=(general[:-1],OUTPUT_BYTES)
    bad['trailing_input']=(general+b'\0',OUTPUT_BYTES)
    bad['short_output']=(general,OUTPUT_BYTES-1)
    bad['zero_D']=(replace_signed(general,D_AT,0),OUTPUT_BYTES)
    bad['negative_zero_Q']=(replace_word(replace_signed(general,Q_AT,0),Q_AT+MAG_BYTES,1),OUTPUT_BYTES)
    bad['negative_zero_RHS']=(replace_word(replace_signed(general,last+ROW_RHS_AT,0),last+ROW_RHS_AT+MAG_BYTES,1),OUTPUT_BYTES)
    bad['both_fixed_actions']=(replace_word(replace_word(general,first+16,4),first+24,5),OUTPUT_BYTES)
    assert set(bad)==set(STRUCTURAL_NEGATIVE_NAMES)
    for name in STRUCTURAL_NEGATIVE_NAMES:
        raw,size=bad[name];result.append({'name':name,'input':raw,'output_bytes':size,'pass':False,'structural_refusal':True})
    qi=int(q[0]*D);li=int(lambdas[0]*D)
    badproof={
      'broken_stationarity_Q':replace_signed(general,Q_AT,qi+1),
      'changed_nonnegative_lambda':replace_signed(general,LAMBDA_AT,li+1),
      'active_rhs_not_tight':replace_signed(general,first+ROW_RHS_AT,0),
      'box_lower_excludes_Q':replace_word(general,LOWER_WORDS_AT,0x3f800000),
      'wrong_RN_word':replace_word(general,CANDIDATE_WORDS_AT,0),
      'odd_RN_midpoint':replace_word(normalhalf,CANDIDATE_WORDS_AT,0xbf000001),
      'negative_zero_for_exact_zero':replace_word(zero,CANDIDATE_WORDS_AT,0x80000000),
    }
    at=COMMON_BYTES+4*ROW_BYTES+FIXED_ROW_BYTES
    badproof['strict_fixed_tie']=replace_word(replace_word(general,at+24,0),at+32,1<<63)
    badproof['last_batch_rhs_too_high']=replace_signed(final,COMMON_BYTES+350*ROW_BYTES+ROW_RHS_AT,D)
    assert set(badproof)==set(PROOF_NEGATIVE_NAMES)
    for name in PROOF_NEGATIVE_NAMES:
        result.append({'name':name,'input':badproof[name],'output_bytes':OUTPUT_BYTES,'pass':False,'structural_refusal':False})
    assert len(result)==CONTROL_CALLS==54 and len({x['name'] for x in result})==54
    return result
