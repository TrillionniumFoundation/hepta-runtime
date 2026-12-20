"""Twenty-four finite functional fixtures, defined but not evaluated in preparation."""
SIGN=1<<63
ZERO=0
ONE=0x3ff0000000000000
HALF=0x3fe0000000000000
QUARTER=0x3fd0000000000000
MAX64=0x7fefffffffffffff
DEFAULT_RANKS=[0,1,2,3,4,5]
TERMINAL_FIRST=[5,1,2,3,4,0]
TERMINAL_BEFORE_STOP=[1,2,3,4,5,0]

def pow2_word(exponent):
    if not -1074<=exponent<=1023:
        raise ValueError('finite binary64 power')
    return 1<<(exponent+1074) if exponent<-1022 else (exponent+1023)<<52

def row(mask,target,s=0,u1=0,u2=0,u3=0,margin=None,ranks=None,sid=0):
    margins=[0]*6
    for j,w in (margin or {}).items():margins[j]=w
    return {'state_id':sid,'legal_mask':mask,'target':target,
        'tie_ranks':list(DEFAULT_RANKS if ranks is None else ranks),
        'score_words':[0,u1,u2,u3,s^SIGN,s],'margin_words':margins}

def fixture_specs():
    low=row(33,0,margin={5:QUARTER},sid=1)
    up=row(33,5,s=HALF,margin={0:QUARTER},sid=2)
    open_low=row(33,0,s=QUARTER,ranks=TERMINAL_BEFORE_STOP,sid=3)
    positive_open=row(33,0,ranks=TERMINAL_BEFORE_STOP,sid=4)
    upper_small=row(33,5,s=pow2_word(-150),ranks=TERMINAL_FIRST,sid=5)
    zero_low=row(33,0,sid=6)
    zero_up=row(33,5,ranks=TERMINAL_FIRST,sid=7)
    zero_up['score_words'][0]=SIGN
    huge_independent=row(6,1,u1=MAX64|SIGN,u2=MAX64,margin={2:MAX64},sid=8)
    # The assertions below are hand-specified outcomes, separate from the oracle.
    specs=[
        ('empty-signed-domain',[],False,{'real_feasible':True,'L':None,'U':None,'f32_nonempty':True}),
        ('closed-lower',[low],False,{'real_feasible':True,'L':'1/4','Lopen':False}),
        ('closed-upper',[up],False,{'real_feasible':True,'U':'1/4','Uopen':False}),
        ('closed-singleton',[low,up],False,{'real_feasible':True,'L':'1/4','U':'1/4','f32_min_word':0x3e800000,'f32_max_word':0x3e800000}),
        ('open-singleton-empty',[open_low,up],False,{'real_feasible':False,'L':'1/4','U':'1/4','Lopen':True,'f32_nonempty':False}),
        ('positive-open-zero',[positive_open],False,{'real_feasible':True,'L':'0','Lopen':True,'f32_min_word':1}),
        ('negative-open-zero',[row(33,5,sid=9)],False,{'real_feasible':True,'U':'0','Uopen':True,'f32_max_word':0x80000001}),
        ('independent-tie-failure',[row(6,1,ranks=[0,2,1,3,4,5],sid=10)],False,{'real_feasible':False,'independent_failures':1,'failure_map':[4]}),
        ('independent-positive-margin',[row(6,1,u1=ONE,margin={2:ONE},sid=11)],False,{'real_feasible':True,'independent_failures':0}),
        ('wrong-terminal-direction',[row(48,4,s=HALF,sid=12)],False,{'real_feasible':False,'independent_failures':1,'failure_map':[32]}),
        ('illegal-target',[row(32,0,sid=13)],False,{'real_feasible':False,'invalid_targets':1,'failure_map':[64],'comparisons':0,'f32_nonempty':True}),
        ('explicit-nonnegative-domain-conflict',[row(33,5,s=HALF|SIGN,ranks=TERMINAL_FIRST,sid=14)],True,{'real_feasible':False,'L':'0','U':'-1/2','Lkind':2,'f32_nonempty':False}),
        ('real-nonempty-no-F32',[positive_open,upper_small],False,{'real_feasible':True,'L':'0','Lopen':True,'f32_nonempty':False}),
        ('signed-zero-singleton',[zero_low,zero_up],False,{'real_feasible':True,'L':'0','U':'0','f32_min_word':0,'f32_max_word':0}),
        ('three-maxfinite-wide-cancellation',[huge_independent],False,{'real_feasible':False,'independent_failures':1,'native_return':0}),
        ('lower-above-F32-finite-range',[row(34,1,s=HALF,u1=MAX64|SIGN,margin={5:MAX64},sid=15)],False,{'real_feasible':True,'f32_nonempty':False}),
        ('upper-below-F32-finite-range',[row(34,5,s=ONE|SIGN,u1=MAX64,margin={1:MAX64},sid=16)],False,{'real_feasible':True,'f32_nonempty':False}),
        ('F64-min-subnormal-margin',[row(33,0,margin={5:1},sid=17)],False,{'real_feasible':True,'f32_min_word':1}),
        ('only-target-legal',[row(2,1,sid=18)],False,{'real_feasible':True,'comparisons':0,'f32_nonempty':True}),
    ]
    cases=[{'name':name,'rows':rows,'nonnegative':domain,'manual':expect,
            'expected_return':0,'mutation':None} for name,rows,domain,expect in specs]
    bad_nan=row(1,0,u1=0x7ff8000000000001,sid=19)
    bad_margin=row(33,0,margin={5:SIGN|1},sid=20)
    cases += [
        {'name':'reject-nonfinite-even-inactive-score','rows':[bad_nan],'nonnegative':False,
         'manual':{'output_unchanged':True},'expected_return':4,'mutation':None},
        {'name':'reject-negative-finite-margin','rows':[bad_margin],'nonnegative':False,
         'manual':{'output_unchanged':True},'expected_return':4,'mutation':None},
        {'name':'reject-duplicate-tie-ranks','rows':[zero_low],'nonnegative':False,
         'manual':{'output_unchanged':True},'expected_return':2,'mutation':'set-row0-rank-word-to-zero-and-refreeze'},
        {'name':'reject-expected-binding-mismatch','rows':[zero_low],'nonnegative':False,
         'manual':{'output_unchanged':True},'expected_return':3,'mutation':'toggle-expected-contract-commitment-bit'},
        {'name':'reject-state-budget-before-row-read','rows':[],'nonnegative':False,
         'manual':{'output_unchanged':True},'expected_return':2,'mutation':'set-header-state-count-2289-and-refreeze'},
    ]
    return cases
