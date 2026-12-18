"""Archive completed original bytes; no model, kernel or scientific evaluation."""
from pathlib import Path
import hashlib,json,os,resource,signal,sys,time,zipfile
resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_AS,(134217728,134217728))
resource.setrlimit(resource.RLIMIT_FSIZE,(16777216,16777216));signal.alarm(30);start=time.monotonic()
run=Path('/tmp/wsp601614-hia-gamma34-saved71433-run-20261218-v1')
payload=Path('/tmp/wsp601614-hia-gamma34-saved71433-payload-20261218-v1')
io_source=run/'source/io_support.py'
assert hashlib.sha256(io_source.read_bytes()).hexdigest()=='5d0fa5342ee20e04feefdc7343128314e0524554b299a6e5aa91dee9b0881d98'
sys.dont_write_bytecode=True;sys.path.insert(0,str(run/'source'))
from io_support import stable_read,sha,need,canonical,write_new
supervisor=stable_read(run/'SUPERVISOR_RESULT.json',65536);result=stable_read(run/'output/RESULT.json',65536)
need(sha(supervisor)=='ed57f8208ea57702baecab1f7a437a818c538a62161af8c8cfb27c80c8b20e8b','original supervisor')
need(sha(result)=='8418f692c6f693441a4049faae09e1af0ae3694623e80d5040bf53c2279d2207','original result')
need(json.loads(supervisor)['passed'] and json.loads(result)['native_calls']==36,'complete original terminal')
contents={}
for prefix,root in [('run',run),('payload',payload)]:
    for path in sorted(root.rglob('*')):
        need(not path.is_symlink(),'no symbolic originals')
        if path.is_file():contents[prefix+'/'+str(path.relative_to(root))]=stable_read(path,8<<20)
need(len(contents)<=192 and sum(map(len,contents.values()))<=32<<20,'bounded original set')
manifest={'files':[{'path':n,'bytes':len(b),'sha256':sha(b)} for n,b in sorted(contents.items())],
          'all_original_run_and_payload_files':True,'new_scientific_calls':0}
manifest_raw=canonical(manifest)+b'\n'
out=Path('/tmp/wsp601614-hia-gamma34-saved71433-archives-20261218-v1');out.mkdir(mode=0o700,exist_ok=False)
need(os.statvfs(out).f_bavail*os.statvfs(out).f_frsize>=67108864,'64MiB free disk')
public={n:b for n,b in contents.items() if '/private/' not in n and n.endswith(('.json','.jsonl','.py','.stdout','.stderr'))}
outputs={}
for label,selected in [('full',contents),('public',public)]:
    path=out/('GAMMA34_SAVED71433_'+label+'.zip')
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,raw in sorted(selected.items()):z.writestr(name,raw)
        z.writestr('ARCHIVE_CONTENT_MANIFEST.json',manifest_raw)
    data=stable_read(path,16<<20)
    outputs[label]={'path':str(path),'bytes':len(data),'sha256':sha(data),'members':len(selected)+1,
                    'public_subset':label=='public','manifest_lists_all_full_originals':True}
receipt={'archives':outputs,'manifest_sha256':sha(manifest_raw),'original_files':len(contents),
         'original_bytes':sum(map(len,contents.values())),'wall_seconds':time.monotonic()-start,
         'CPU_seconds':time.process_time(),'maxrss_KiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'new_scientific_calls':0}
write_new(out/'ARCHIVE_RECEIPT.json',canonical(receipt)+b'\n')
print(json.dumps(receipt,sort_keys=True),flush=True)
