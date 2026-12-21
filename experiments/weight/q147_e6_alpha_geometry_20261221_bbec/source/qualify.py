"""Fixed toy arithmetic only. Never reads an actual model or geometry input."""
from common import *
from ieee import *
from geometry import Bounds, Forms, model_head, same_non_q
import argparse, copy, traceback

def exact_rn32_for_toy(x,zero=0):
    if x == 0:
        return zero
    negative=x<0
    x=abs(x)
    need(x<=exact32(MAX32),'toy finite extent')
    lo,hi=0,MAX32
    while lo<hi:
        mid=(lo+hi+1)//2
        if exact32(mid)<=x:
            lo=mid
        else:
            hi=mid-1
    if exact32(lo)==x:
        best=lo
    else:
        a,b=x-exact32(lo),exact32(lo+1)-x
        best=lo if a<b or (a==b and not lo&1) else lo+1
    return best | (SIGN32 if negative else 0)

def bounds_test():
    b=Bounds();b.add(['zero'],F(0),F(0),F(0));b.add(['increase'],F(1),F(2),F(0))
    b.add(['tight1'],F(1,2),F(-2),F(1,4));b.add(['tight2'],F(1,4),F(-1),F(1,8))
    need(b.linear==F(1,4) and b.outer==F(3,8) and len(b.linear_rows)==2,'exact limits and ties')
    try:
        b.add(['bad'],F(-1),F(1),F(0))
    except ValueError:
        return
    raise AssertionError('bad baseline not rejected')

def rhs_test():
    rhs=F(1,3); rounded=F(float(rhs))
    need(rounded<rhs and rounded-rounded==0 and rounded-rhs<0,'original RHS is not rounded RHS')

def box_B_test():
    outer,inner=Bounds(),Bounds()
    outer.add(['upper'],F(1),F(-1),F(0));inner.add(['upper'],F(1,2),F(-1),F(0))
    need(outer.linear==1 and inner.linear==F(1,2),'outer versus directed inner')
    need(F(0)**2+F(5)**2>16,'fixed B radius cannot be omitted')

def neighbor_test():
    need(neighbor(bits32(1.0),1)==bits32(1.0)+1,'positive neighbor')
    need(neighbor(bits32(-1.0),1)==bits32(-1.0)-1,'negative neighbor')
    need(neighbor(0,-1)==SIGN32+1 and neighbor(SIGN32,1)==1,'zero neighbor')
    for b in [1,2,bits32(1.0),bits32(1.0)+1,bits32(2.0),bits32(-1.0)]:
        adjacent=neighbor(b,1)
        midpoint=(exact32(b)+exact32(adjacent))/2
        need(exact_rn32_for_toy(midpoint)==(b if not b&1 else adjacent),'nearest even tie')
    need(rounding_bound(F(0),power2(-149),24)==power2(-150),'subnormal absolute error')

def double_round_test():
    b=bits32(1.0)+1
    midpoint=(exact32(b)+exact32(b+1))/2
    x=midpoint-power2(-54)
    need(exact_rn32_for_toy(x)==b,'ideal lower side')
    need(F(float(x))==midpoint and bits32(float(x))==b+1,'binary64 midpoint then F32 changes side')

def signed_zero_test():
    need(actual_path_for_synthetic_only(-0.0,-0.0,0.0)==SIGN32,'alpha0 copies reference')
    need(actual_path_for_synthetic_only(-0.0,-0.0,0.5)==0,'positive alpha full arithmetic changes -0')
    need(actual_path_for_synthetic_only(0.0,-0.0,0.5)==0,'+0 plus -0 remains +0')
    need(not unchanged_coordinate(SIGN32,-0.0,F(1))['proved'],'signed zero not falsely proved')
    need(unchanged_coordinate(0,-0.0,F(1))['proved'],'positive zero known stable')

def enclosure_test():
    pairs=[(1.0,2.0),(-1.0,1.0),(word32(1),word32(7)),
           (word32(bits32(1.0)+1),2.0),(0.0,-word32(1)),(-0.0,-0.0)]
    alphas=[0.0,2.0**-1074,2.0**-54,2.0**-30,0.25,0.5,0.75,1.0]
    for e,c in pairs:
        for U in [F(1,4),F(1,2),F(1)]:
            enc=path_enclosure(e,c,U)
            for alpha in alphas:
                if F(alpha)>U:
                    continue
                d64=c-e;product=alpha*d64;z=e+product
                exact=F(e)+F(alpha)*(F(c)-F(e))
                need(abs(F(z)-exact)<=enc['pre_F32_error_bound'],'pre-F32 bound covers actual toy')
                actual=exact32(actual_path_for_synthetic_only(e,c,alpha))
                need(abs(actual-exact)<=enc['total_error_bound'],'full error bound covers actual toy')

def reentry_test():
    u=power2(-23);alpha=float(3*u/4)
    e=(1.0,1.0);c=(2.0,1.875)
    need(F(alpha)*(F(c[1])-1-(F(c[0])-1))<0,'ideal ray fails')
    out=[actual_path_for_synthetic_only(x,y,alpha) for x,y in zip(e,c)]
    need(out[0]==out[1]==bits32(1.0)+1,'same distinct rounded words reenter guard')

def necessary_test():
    e=(1.0,1.0);c=(2.0,1.875);s=F(0);m=F(-1,8)
    error=sum((path_enclosure(x,y,F(1))['total_error_bound'] for x,y in zip(e,c)),F(0))
    b=Bounds();b.add(['reentry'],s,m,error)
    need(b.linear==0 and b.outer>=3*power2(-23)/4,'necessary bound retains actual reentry')
    for alpha in [0.0,2.0**-26,3.0*2.0**-25,2.0**-20,0.5,1.0]:
        actual=[exact32(actual_path_for_synthetic_only(x,y,alpha)) for x,y in zip(e,c)]
        if actual[1]>=actual[0]:
            need(F(alpha)<=b.outer,'all toy feasible alpha satisfy necessary upper bound')

def containment_test():
    need(unchanged_coordinate(bits32(1.0),2.0,power2(-30))['proved'],'small interval stays in original cell')
    need(not unchanged_coordinate(bits32(1.0),2.0,power2(-20))['proved'],'large interval not certified')
    need(unchanged_coordinate(SIGN32,-0.0,F(0))['proved'],'no positive alpha control only')
    b=bits32(1.0)+1
    lo,hi,closed=cell(b)
    need(not closed and lo<exact32(b)<hi,'odd-mantissa cell excludes both ties')

def forms_test():
    h=tuple([F(1,2),F(-1,4)]+[F(0)]*46+[F(1)])
    raw=struct.pack('<49d',*map(float,h))
    fake={'old_H_words':raw,'new_H_words':raw,'new_gid_offsets':{7:0}}
    q=tuple(F(i,100) for i in range(147));counts=Counter()
    f=Forms(fake,{'q':q},counts,Budget())
    direct=sum((x*y for x,y in zip(h,q[:49])),F(0))
    need(f.value('q',0,0,1)==direct and f.value('q',0,0,0)==0,'fixed/continuation form')
    need(f.value('q',0,0,1)==direct and counts['cached_exact_dot_products']==1,'cache identity')
    need(f.value('q',1,7,2,True)==sum((abs(x)*y for x,y in zip(h,q[49:98])),F(0)),
         'absolute error sparse form')

def layout_test():
    model={'network':{'w2':[[float(i*48+j) for j in range(48)] for i in range(4)],
                      'b2':[1000.0,1001.0,1002.0,1003.0]},'fixed':'same'}
    head=model_head(model)
    need(len(head)==196 and head[48]==1000.0 and head[49]==48.0 and head[147]==144.0,'Q147+B49 order')
    changed=copy.deepcopy(model);changed['network']['w2'][0][0]=123.0
    same_non_q(changed,model)
    changed['network']['w2'][3][0]=125.0
    try:
        same_non_q(changed,model)
    except ValueError:
        return
    raise AssertionError('non-Q change not rejected')

def radius_test():
    for A,E2,answer in [(F(9),F(1),True),(F(9),F(4),False),(F(25),F(0),False)]:
        r=16-A-E2
        need((r>=0 and r*r>=4*A*E2)==answer,'exact algebraic rounding radius sufficient test')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    root=Path(__file__).resolve().parents[1]
    destination=root/args.output
    need(destination.parent.resolve()==root.resolve(),'qualification result at preparation root')
    start_wall,start_cpu=time.monotonic(),time.process_time()
    runtime=profile()
    tests=[bounds_test,rhs_test,box_B_test,neighbor_test,double_round_test,signed_zero_test,
           enclosure_test,reentry_test,necessary_test,containment_test,forms_test,layout_test,radius_test]
    outcomes=[]
    try:
        for test in tests:
            test()
            outcomes.append({'name':test.__name__,'passed':True})
    except BaseException as error:
        outcomes.append({'name':test.__name__,'passed':False,'type':type(error).__name__,
                         'message':str(error),'traceback':traceback.format_exc()})
    source_pins=[{'relative_path':str(p.relative_to(root)),**pin(p.read_bytes())}
                 for p in sorted((root/'source').glob('*.py'))]
    result={'schema':'hepta.alpha-geometry.synthetic-qualification.v1','tests':outcomes,
            'all_passed':len(outcomes)==len(tests) and all(x['passed'] for x in outcomes),
            'runtime_profile':runtime,'source_files':source_pins,
            'actual_geometry_input_reads':0,'actual_geometry_runs':0,'new_actual_candidates':0,
            'Actor_calls':0,'fit_calls':0,'DP_calls':0,'Fresh64_reads':0,
            'CPU_seconds':time.process_time()-start_cpu,'wall_seconds':time.monotonic()-start_wall}
    save(destination,result)
    print(json.dumps({'all_passed':result['all_passed'],'groups':len(outcomes),
                      'CPU_seconds':result['CPU_seconds'],'wall_seconds':result['wall_seconds']}))
    need(result['all_passed'],'synthetic qualification failure retained')

if __name__=='__main__':
    main()
