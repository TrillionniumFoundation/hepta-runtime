"""Freeze two actual wires; one host projection reference, no new norm/model."""
from pathlib import Path
import json,os,struct,sys,time,traceback
from fractions import Fraction
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'source'))
from io_support import canonical,need,parse,pin_read,sha,stable_read
from native_driver import persist
from box_reference import pack_wire,expected_output
from actual_wire import bound_wire,cached_expected_output
from actual_inputs import verify_existing_lift

KEY='wsp4f65-e6-actual-wire-preparation-20261221-v1'
REMOTE='/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-native-owner-20261221-v1'
N=112263146002103006206191890674319089359

def save(root,name,value):
    raw=value if type(value) is bytes else canonical(value)+b'\n'
    persist(root/name,raw);return {'path':name,'bytes':len(raw),'sha256':sha(raw)}

def main():
    need(not sys.flags.optimize and sys.flags.isolated==sys.flags.no_site==1,'fixed isolated preparation')
    need(len(sys.argv)==2,'fixed preparation protocol SHA')
    raw=stable_read(ROOT/'ACTUAL_PREPARATION_FROZEN.json',1<<20)
    need(sha(raw)==sys.argv[1],'preparation pin');p=parse(raw)
    for item in p['files']:pin_read(ROOT,item)
    out=ROOT/'actual_inputs_v1';out.mkdir(mode=0o700,exist_ok=False)
    fd=os.open(out.parent,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
    save(out,'CLAIM.json',{'execution_key':KEY,'protocol_sha256':sha(raw),'retry_forbidden':True,
        'native_or_model_calls_before_claim':0,'unix_ns':time.time_ns()})
    start=time.process_time();wall=time.monotonic();counts={'host_projection_rows_started':0,
        'host_projection_rows_completed':0,'existing_F32_lift_word_checks':0,
        'new_host_norms':0,'model_JSON_parses':0,'native_calls':0,'new_candidates':0}
    result=None;error=None
    try:result=prepare(out,p,counts)
    except BaseException as exc:error={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    record={'schema':'hepta.e6-owner.actual-input-preparation.v1','execution_key':KEY,
        'protocol_sha256':sha(raw),'completed':error is None,'error':error,'counts':counts,
        'CPU_seconds':time.process_time()-start,'wall_seconds':time.monotonic()-wall,'result':result}
    save(out,'RESULT.json',record);print(json.dumps(record));return int(error is not None)

def prepare(out,p,counts):
    inputs=ROOT/'inputs'
    source=(inputs/'SHARED_PARAMETERS.f64le').read_bytes();need(len(source)==686*8,'original source container')
    r=source[490*8:686*8];b=source[441*8:490*8];r3=source[:147*8]+b
    q32=(inputs/'E6_Q147.f32le').read_bytes();q64=(inputs/'E6_Q147.f64le').read_bytes();e6=q64+b
    counts['existing_F32_lift_word_checks']=verify_existing_lift(q32,q64)
    for name,raw,expected in [('ORIGINAL_R196.f64le',r,'cd5aaef2fef36f1185d6f433c01c6fd538e49342d1311824aae24422948f9e44'),
        ('R3_HEAD196.f64le',r3,'1470ad6ed720942cf0b86b33cedbd85d17a73fb561ff21eaf82143e8b24fac5d'),
        ('E6_HEAD196.f64le',e6,'97999769775dcd1eb7c37e498500bcaf377a12d472343be36c718dc8124060c8')]:
        need(sha(raw)==expected,'already qualified complete head '+name);save(out,name,raw)
    domain=parse((inputs/'UPSTREAM_DOMAIN.json').read_bytes())
    old46686=parse((inputs/'UPSTREAM_ORIGINAL46686.json').read_bytes())
    oldstep=Fraction(domain['stored_squared_L2_distance_from_R3_q0_exact'])
    stepgrid=oldstep*(1<<2148);need(stepgrid.denominator==1,'cached squared-grid serialization')
    budget=588*Fraction(N,1<<128)**2
    need(oldstep<=budget,'stored old step below redundant transport cap; not a new norm')
    spec={'schema':'hepta.e6-owner.original-contract-and-cached-rejection.v1',
        'R196_sha256':sha(r),'original_container_sha256':sha(source),'e6_Q147_f32_sha256':sha(q32),
        'e6_head196_sha256':sha(e6),'R3_head196_sha256':sha(r3),'fixed_B49_sha256':sha(b),
        'original_eta_numerator':str(N),'original_eta_denominator_power':128,
        'radius_squared':16,'dimension':196,'Q_dimensions':147,'B_dimensions':49,
        'R_B_is_candidate_B':False,'new_candidates':0,'new_quality_forward_calls':0,
        'e6_gzip_sha256':sha((inputs/'E6_MODEL.json.gz').read_bytes()),
        'R3_gzip_sha256':sha((inputs/'R3_MODEL.json.gz').read_bytes()),
        'transport_cap_squared':str(budget),'transport_derivation':'147*(2*eta)^2; original R4 separately required',
        'cached_original46686_sha256':sha((inputs/'UPSTREAM_ORIGINAL46686.json').read_bytes()),
        'cached_quality_result_sha256':sha((inputs/'E6_ORIGINAL_RESULT.json').read_bytes()),
        'cached_quality_gate':'both full177 reference_r3 root/state nondecrease booleans must be true; existing e6 rejected',
        'historical_R3_old_active_failures':2,'restoration_is_promotion':False}
    specpin=save(out,'PROBLEM_SPEC.json',spec)
    return prepare_wires(out,p,counts,r,r3,e6,q32,q64,source,old46686,specpin,budget,stepgrid)

def prepare_wires(out,p,counts,r,r3,e6,q32,q64,source,old46686,specpin,budget,stepgrid):
    e6gzip=(ROOT/'inputs/E6_MODEL.json.gz').read_bytes();lo=N&((1<<64)-1);hi=N>>64
    rows=[(rw,lo,hi,128,qw) for rw,qw in zip(struct.unpack('<196Q',r)[:147],struct.unpack('<147Q',q64))]
    bindings=[bytes.fromhex(h) for h in [specpin['sha256'],sha(source),sha(e6gzip),sha(q32),sha(e6)]]
    wire,header=pack_wire(rows,bindings)
    counts['host_projection_rows_started']=147
    save(out,'HOST_REFERENCE_INTENT.json',{'coordinates':147,'parameter_searches':0,'target_is_existing_e6':True})
    expected,details=expected_output(rows,header)
    counts['host_projection_rows_completed']=len(details)
    selected=b''.join(struct.pack('<I',d['fields'][5]) for d in details)
    need(selected==q32,'planner leaves every existing e6 F32 storage word unchanged')
    cases=[]
    for name,kernel,w,h,e,rows_count,size,sentinel in [
        ('e6_original_box','box',wire,header,expected,147,101312,'a5'),
        ('e6_original_R4','r4',bound_wire(r,e6,specpin['sha256'],source,e6gzip),None,None,196,2048,'r4-pattern')]:
        if kernel=='r4':
            h=w[:256];e=cached_expected_output(h,old46686['full196_parent_norm_squared_exact'])
        item={'id':name,'kernel':kernel,'physical_rows':rows_count,'output_bytes':size,
              'sentinel':sentinel,'expected_status':0,'output_mode':kernel+'_full'}
        if kernel=='r4':item['within']=True
        for suffix,value in [('wire',w),('header',h),('expected',e)]:item[suffix]=save(out,name+'.'+suffix,value)
        cases.append(item)
    save(out,'HOST_REFERENCE_DETAILS.json',{'coordinates':details,'selected_f32_sha256':sha(selected),
        'reference_computation_is_new_work':True,'new_candidate':False,'new_norms':0})
    transport={'numerator_hex':format(budget.numerator,'x'),'denominator_hex':format(budget.denominator,'x')}
    facts={'problem_sha256':specpin['sha256'],'r3_head_sha256':sha(r3),'e6_head_sha256':sha(e6),
        'r3_gzip_sha256':sha((ROOT/'inputs/R3_MODEL.json.gz').read_bytes()),'e6_gzip_sha256':sha(e6gzip),
        'transport_squared_budget':transport,'cached_source_step_grid_hex':format(stepgrid.numerator,'x'),
        'original_eta':{'numerator':str(N),'denominator_power':128},'cases':cases,
        'reference_R4_is_serialized_old_scalar':True,'new_host_norms':0,
        'candidate_R4_squared_exact':old46686['full196_parent_norm_squared_exact']}
    save(out,'ACTUAL_INPUT_FACTS.json',facts)
    profile=parse((ROOT/'installation/patch.profile.json').read_bytes())
    config={'controller_workspace_roots':[REMOTE+'/frozen/inputs'],'state_dir':REMOTE+'/execution_v1/state',
        'hosts':{'fixture':{'allow_execute':False,'allow_write':False,'remote_state_dir':REMOTE+'/unused',
                            'ssh_target':'unused-never-contacted'}},
        'weight_gzip_f64_hia':{'schema':'hepta.weight.gzip-f64-mcp-installation.research.v1',
            'profile_path':REMOTE+'/frozen/installation/patch.profile.json',
            'profile_sha256':sha((ROOT/'installation/patch.profile.json').read_bytes()),
            'kernel_path':REMOTE+'/frozen/installation/patch.so','original_profile_is_qualification_snapshot':True}}
    need(profile['owner_MCP_route_installed'] is False and profile['production_eligible'] is False,'old profile unchanged')
    save(out,'RUNTIME_CONFIG.json',config)
    for item in p['files']:pin_read(ROOT,item)
    return {'cases':cases,'facts_sha256':sha((out/'ACTUAL_INPUT_FACTS.json').read_bytes()),
            'problem_sha256':specpin['sha256'],'selected_F32_equal_existing_e6':True}

if __name__=='__main__':raise SystemExit(main())
