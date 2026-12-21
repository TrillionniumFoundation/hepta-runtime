"""Frozen ordinary platform/source and exact prior actual evidence identities."""
from pathlib import Path
import ctypes
import os
import resource
import sys
from io_support import need,read_pin
KEY='wsp601614-real9093-cut95-aggregate-retained-projection-20261221-v2'
def check_inputs(p):
    rows=[]
    for x in p['inputs']:
        read_pin(x)
        rows.append({'role':x['role'],'path':x['resolved'],'bytes':x['bytes'],'sha256':x['sha256']})
    return rows
def check_imports(p):
    allowed={x['resolved']:x for x in p['inputs']}
    names={Path(x['resolved']).stem for x in p['inputs'] if x['role']=='driver' and x['resolved'].endswith('.py')}
    rows=[]
    for name,mod in sorted(sys.modules.items()):
        need(not(name=='hepta' or name.startswith('hepta.')),'no compiler import')
        need(not(name in {'numpy','scipy','torch','jax','tensorflow','fractions','decimal','independent_reference'} or
                 name.startswith(('numpy.','scipy.','torch.','jax.','tensorflow.'))),'no scientific/reference imports')
        if name in names or name in p['pinned_platform_modules']:
            path=str(Path(mod.__file__).resolve());need(path in allowed,'closed imported module '+name)
            read_pin(allowed[path]);rows.append({'module':name,'path':path,'sha256':allowed[path]['sha256']})
    return rows
def require_host(p,root,output):
    need(p['key']==KEY and p['preparation_root']==str(root) and p['worker_root']==str(output),'exact key and roots')
    need(os.uname().sysname=='Linux' and os.uname().machine=='x86_64' and sys.byteorder=='little','Linux x86_64 LE')
    need(ctypes.sizeof(ctypes.c_void_p)==ctypes.sizeof(ctypes.c_long)==ctypes.sizeof(ctypes.c_size_t)==8,'LP64')
    need(sys.flags.isolated==sys.flags.no_site==1 and sys.dont_write_bytecode,'isolated no-site no-bytecode')
    need(str(Path(sys.executable).resolve())==p['host']['python'],'same qualified platform Python')
    need(os.sched_getaffinity(0)=={p['cpu']} and os.getpriority(os.PRIO_PROCESS,0)==15,'one CPU nice15')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(30,31) and resource.getrlimit(resource.RLIMIT_AS)==(1<<30,1<<30)
         and resource.getrlimit(resource.RLIMIT_FSIZE)==(4<<20,4<<20) and resource.getrlimit(resource.RLIMIT_CORE)==(0,0)
         and resource.getrlimit(resource.RLIMIT_NOFILE)==(64,64),'complete worker resource envelope')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'no backend overrides')
    return {'uname':list(os.uname()),'python':sys.version,'affinity':sorted(os.sched_getaffinity(0)),
            'platform_owner_independently_bound':True,'source_integer_bits_not_host_FP_values':True}
