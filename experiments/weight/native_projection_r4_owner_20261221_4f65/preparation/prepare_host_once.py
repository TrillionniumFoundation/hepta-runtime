"""Copy six old synthetic fixtures and freeze the desktop venue; no target call."""
from pathlib import Path
import hashlib,json,os,resource,subprocess,time

ROOT=Path(__file__).resolve().parent;WS=ROOT.parent
REMOTE='/home/qian-qi/.local/state/hepta-research/wsp4f65-e6-native-owner-20261221-v1'

def sha(b):return hashlib.sha256(b).hexdigest()
def write(p,b):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
    os.chmod(p,0o600)
def canonical(x):return (json.dumps(x,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()

def main():
    t=time.process_time();old_children=resource.getrusage(resource.RUSAGE_CHILDREN);dest=ROOT/'host_frozen';dest.mkdir(mode=0o700,exist_ok=False);origins=[]
    def copy(source,relative,expected=None):
        source=Path(source);b=source.read_bytes()
        if expected and (len(b),sha(b))!=(expected['bytes'],expected['sha256']):raise ValueError('original synthetic pin')
        write(dest/relative,b);pin={'path':relative,'bytes':len(b),'sha256':sha(b)}
        origins.append({**pin,'source':str(source)});return pin
    for name in ['host_worker.py','launch_host_once.py','source/io_support.py','source/native_driver.py','source/host_terminal.py']:
        copy(ROOT/name,name)
    kernels={}
    for name,export in [('box','hia_f64_dyadic128_f32_box_project_v2'),('r4','hia_full196_f64_radius4_v1')]:
        kernels[name]={'file':copy(ROOT/('installation/'+name+'.so'),'installation/'+name+'.so'),'export':export}
    cases=[];br=WS/'native_exact_dyadic_box/prepared_inputs_v1';bm=json.loads((br/'MANIFEST.json').read_bytes())
    for index,name in [(0,'box_positive'),(2,'box_empty'),(9,'box_nonfinite')]:
        old=bm['cases'][index]
        item={'id':name,'kernel':'box','physical_rows':old['physical_rows'],'output_bytes':old['output_bytes'],
              'expected_status':old['expected_return'],'sentinel':'a5',
              'output_mode':{'full_normalized':'box_full','incomplete_zero_magic':'box_empty','sentinel_unchanged':'sentinel'}[old['output_mode']]}
        for new,field in [('wire','wire'),('header','binding'),('expected','output')]:
            item[new]=copy(br/old[field]['path'],'inputs/'+name+'.'+new,old[field])
        cases.append(item)
    rr=WS/'native_exact_r4_preparation/preparation_execution_v1'
    rm=json.loads((rr/'inputs/CASE_MANIFEST.json').read_bytes())
    for index,name in [(3,'r4_exact_radius'),(5,'r4_above_radius'),(32,'r4_header_refusal')]:
        old=rm['cases'][index]
        item={'id':name,'kernel':'r4','physical_rows':196,'output_bytes':old['output_bytes'],
              'expected_status':old['expected_native_status'],'sentinel':'r4-pattern',
              'output_mode':'r4_full' if old['kind']=='valid' else 'sentinel'}
        if old['kind']=='valid':item['within']=old['expected_within_radius4']
        for new,field in [('wire','wire'),('header','expected_header'),('expected','expected_output')]:
            item[new]=copy(rr/old[field]['path'],'inputs/'+name+'.'+new,old[field])
        cases.append(item)
    observed=json.loads((ROOT/'support/HOST_LIBRARY_PROBE_V2.json').read_bytes())
    read=json.loads(observed['read']['value']['content'][0]['text'])
    host=json.loads(read['stdout']['text'])
    if host['target_native_calls']!=0 or host['ctypes_long_bytes']!=8:raise ValueError('host observation')
    write(dest/'OLD_SYNTHETIC_ORIGINS.json',canonical({'files':origins,'new_reference_evaluations':0}))
    static=subprocess.run(['readelf','-h','-d','-V','-Ws',str(ROOT/'installation/box.so'),str(ROOT/'installation/r4.so')],capture_output=True,check=True)
    write(dest/'ELF_STATIC_READ.txt',static.stdout)
    caps={'libc_handles':1,'elf_load_started':2,'elf_load_returned':2,'native_started':6,'native_returned':6,
          'fenv_get_started':18,'fenv_get_returned':18,'fenv_set_started':6,'fenv_set_returned':6}
    files=[{'path':str(f.relative_to(dest)),'bytes':f.stat().st_size,'sha256':sha(f.read_bytes())}
           for f in sorted(dest.rglob('*')) if f.is_file()]
    p={'schema':'hepta.e6-owner.desktop-host-functional-protocol.v1',
       'execution_key':'wsp4f65-e6-box-r4-desktop-host-20261221-v1',
       'frozen_root':REMOTE+'/host_frozen','execution_root':REMOTE+'/host_execution_v1',
       'python_executable':'/usr/bin/python3.12','cpu_affinity':[47],'nice':19,
       'parent_cpu_seconds':10,'worker_cpu_seconds':30,'worker_wall_seconds':45,
       'worker_address_space_bytes':1<<30,'worker_maximum_file_bytes':16<<20,'minimum_free_bytes':16<<20,
       'files':files,'host_files':host['files'],'kernels':kernels,'cases':cases,
       'case_order':[c['id'] for c in cases],'counter_caps':caps,
       'scope':{'model_calls':0,'actual_model_inputs':0,'new_candidates':0,'MCP_calls':0,'owner_calls':0,
                'new_reference_evaluations':0,'compiler_calls':0,'assembler_calls':0},
       'readiness':{'requires_independent_review':True,'actual_artifact_stage_authorized_by_this_protocol':False},
       'host_pin_scope':'Observed interpreter, ctypes, loader/libc/libm/libffi; not a full OS reproducibility proof',
       'failure_policy':'retain every intent and raw result; no retry; first failing case stops later calls'}
    write(dest/'PROTOCOL_FOR_REVIEW.json',canonical(p))
    children=resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt={'schema':'hepta.e6-owner.desktop-host-input-preparation.v1','input_copies':18,'kernel_copies':2,
             'CPU_seconds_self':time.process_time()-t,'readelf_returncode':static.returncode,
             'readelf_CPU_seconds':children.ru_utime+children.ru_stime-old_children.ru_utime-old_children.ru_stime,
             'native_calls':0,'reference_evaluations':0,'model_calls':0,'protocol_sha256':sha(canonical(p))}
    write(ROOT/'support/HOST_PREPARATION_RECEIPT.json',canonical(receipt));print(json.dumps(receipt))

if __name__=='__main__':main()
