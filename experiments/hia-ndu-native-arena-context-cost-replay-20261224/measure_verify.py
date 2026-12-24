from pathlib import Path
import sys,os,json,resource,subprocess,time,hashlib
ROOT=Path(sys.argv[1]).resolve();P=ROOT/'hia-json-arena-optimization-prep';OUT=Path(sys.argv[2]);report={}
def cpu():
 r=resource.getrusage(resource.RUSAGE_CHILDREN);return int((r.ru_utime+r.ru_stime)*1e9)
for label,src,so in [('wide','json_arena_size_ascii.hepta','size.so'),('entry','json_arena_size_ascii_entry.hepta','entry.so')]:
 rows=[]
 for k in range(3):
  output=OUT.parent/(label+'-verify-'+str(k)+'.json')
  cmd=[sys.executable,'-B',str(P/'verify_ascii.py'),str(ROOT/'hia-integrated-native-source-packet-candidate'),str(ROOT/'hia-json-arena-size-source-prep/json_arena_size.hepta'),str(P/src),str(ROOT/'hia-json-string-size-source-prep/json_string_size_weighted_inline.hepta'),str(P/so),str(ROOT/'hia-json-arena-size-source-prep/actual/size.so'),str(ROOT/'hia-json-arena-size-source-prep/actual/decoder.so'),str(ROOT/'hia-json-tree-size-source-prep/utf8-actual/ref.so'),str(ROOT/'hia-json-arena-a64-actual/fixtures.bin'),str(output)]
  env=dict(os.environ,PYTHONPATH=str(ROOT/'hia-z3-recovered-4.15.4'));start=cpu();wall=time.monotonic_ns();r=subprocess.run(cmd,env=env,capture_output=True,timeout=60);elapsed=cpu()-start;walltime=time.monotonic_ns()-wall;assert r.returncode==0 and not r.stderr,r.stderr.decode()
  data=json.loads(output.read_bytes());assert data['counts']['native_optimized_calls']==4696 and all(p['result']=='unsat' for p in data['proof'])
  rows.append({'actual_verification_cpu_ns':elapsed,'actual_verification_wall_ns':walltime,'actual_report_sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'native_candidate_calls':4696})
 report[label]=rows
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,sort_keys=True))
