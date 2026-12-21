"""Descriptive arithmetic reanalysis of published graded records; no model or raw regrading.
Original upstream code is retained under inputs/wsa with its MIT LICENSE, but never imported.
"""
from pathlib import Path
from fractions import Fraction
from collections import Counter
import argparse,csv,hashlib,json,math,os,resource,signal,sys,time,traceback

def need(v,m):
 if not v:raise ValueError(m)
def digest(b):return hashlib.sha256(b).hexdigest()
def enc(v):return (json.dumps(v,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
def save(p,v):
 b=enc(v)
 with p.open('xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def fraction(v):return {'numerator':v.numerator,'denominator':v.denominator,'value':float(v)}
def near(a,b):return abs(float(a)-float(b))<=1e-12

def main(a):
 started=time.monotonic();cpu0=time.process_time();root=Path(a.root)
 raw=(root/'PROTOCOL.json').read_bytes();need(digest(raw)==a.protocol_sha256,'PROTOCOL_PIN');p=json.loads(raw)
 need(p['status']=='FROZEN_DESCRIPTIVE_REANALYSIS' and p['event_key']=='wsp4e1f-steering-saved-scores-reanalysis-20261221-v1','EVENT_SCOPE')
 need(digest(Path(__file__).read_bytes())==p['worker_sha256'],'WORKER_PIN')
 for key,limit in [('CPU',(30,31)),('AS',(268435456,268435456)),('FSIZE',(16777216,16777216)),('CORE',(0,0))]:
  typ=getattr(resource,'RLIMIT_'+key);old=resource.getrlimit(typ);need(all(o==resource.RLIM_INFINITY or n<=o for n,o in zip(limit,old)),'NO_LIMIT_RAISE');resource.setrlimit(typ,limit)
 def stop(s,f):raise TimeoutError('REANALYSIS_WALL30')
 signal.signal(signal.SIGALRM,stop);signal.alarm(30)
 def audit(event,args):
  if event in ('socket.connect','socket.getaddrinfo','socket.bind','subprocess.Popen','os.system'):raise PermissionError('OFFLINE_STDLIB_ONLY')
 sys.addaudithook(audit)
 out=root/'run';out.mkdir(mode=0o700,exist_ok=False)
 result={'schema':'hepta.published-graded-record-reanalysis.v1','passed':False,'event_key':p['event_key'],'model_calls':0,'training_steps':0,'raw_generations_read':0,'new_grading_calls':0,'random_draws':0,'upstream_modules_imported':0,'strict_joint_counts_observed':False,'third_party_results_not_our_model_reproduction':True}
 try:
  mraw=(root/'INPUT_MANIFEST.json').read_bytes();need(digest(mraw)==p['input_manifest_sha256'],'MANIFEST_PIN');manifest=json.loads(mraw)
  need(manifest['commit']==p['upstream_commit'] and len(manifest['files'])==17,'INPUT_SET')
  file_data={}
  for f in manifest['files']:
   b=(root/'inputs'/f['path']).read_bytes();need(len(b)==f['bytes'] and digest(b)==f['sha256'],'INPUT_SHA:'+f['path']);need(hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==f['git_blob'],'GIT_BLOB');file_data[f['path']]=b
  need(set(x.relative_to(root/'inputs').as_posix() for x in (root/'inputs').rglob('*') if x.is_file())==set(file_data),'EXACT_INPUT_PATHS')
  published=json.loads(file_data['results/e3.json']);datasets={};csv_rows=[]
  for dataset,n in p['datasets'].items():
   arms={};ids=None
   for arm,description in p['arms'].items():
    stem=description['stem'].format(s=dataset);rows=json.loads(file_data['results/runs/'+stem+'.per_problem.json']);summ=json.loads(file_data['results/runs/'+stem+'.scores.json'])
    need(type(rows) is list and len(rows)==n,'ROW_COUNT');byid={}
    for row in rows:
     need(type(row['id']) is str and row['id'] not in byid,'UNIQUE_ID');values=row['correct'];need(type(values) is list and len(values)==4 and all(type(x) is int and x in (0,1) for x in values),'FOUR_BINARY_GRADES');byid[row['id']]=values
    current=set(byid);need(ids is None or ids==current,'PAIRED_ID_SET');ids=current
    total=n*4;ok=sum(sum(v) for v in byid.values());accuracy=Fraction(ok,total)
    need(summ['n_problems']==n and summ['samples']==4 and summ['total']==total and summ['missing']==0 and summ['ok']==ok and near(summ['acc'],accuracy),'SAVED_SUMMARY_EXACT_COUNTS')
    cut=summ['cut'];need(type(cut) is int and 0<=cut<=total and near(summ['cut_share'],Fraction(cut,total)),'SAVED_CUT_COUNTS_CONSISTENCY')
    pub=published['test'][dataset][description['published_label']]
    need(near(pub['acc'],accuracy) and near(pub['cut'],Fraction(cut,total)) and near(pub['mean_tokens'],summ['mean_tokens']),'PUBLISHED_E3_SUMMARY')
    cap_counts={}
    for cap in (4096,8192,16384):
     key='correct_cap'+str(cap)
     if any(key in row for row in rows):
      need(all(key in row and len(row[key])==4 and all(type(x) is int and x in (0,1) for x in row[key]) for row in rows),'COMPLETE_CAP_ARRAYS')
      count=sum(sum(row[key]) for row in rows);need(near(Fraction(count,total),summ['acc_cap'+str(cap)]),'CAP_SUMMARY');cap_counts[str(cap)]=count
    completion=total-cut;lower=max(0,ok-cut);upper=min(ok,completion)
    cover={str(k):fraction(sum((Fraction(1)-Fraction(math.comb(4-sum(v),k) if 4-sum(v)>=k else 0,math.comb(4,k)) for v in byid.values()),Fraction(0))/n) for k in (1,2,3,4)}
    arms[arm]={'byid':byid,'summary':{'problems':n,'graded_samples':total,'graded_correct':ok,'graded_accuracy':fraction(accuracy),'reported_cut_samples':cut,'reported_cut_share':fraction(Fraction(cut,total)),'reported_mean_generated_tokens':summ['mean_tokens'],'mean_tokens_not_recomputed_without_raw_generations':True,'completed_correct_count_frechet_bounds':[lower,upper],'completed_correct_accuracy_frechet_bounds':[fraction(Fraction(lower,total)),fraction(Fraction(upper,total))],'finished_correct_joint_unobserved':True,'four_record_subsampling_coverage':cover,'all_four_graded_correct_problems':sum(sum(v)==4 for v in byid.values()),'zero_of_four_graded_correct_problems':sum(sum(v)==0 for v in byid.values()),'graded_prefix_cap_correct_counts':cap_counts}}
   paired={}
   for left,right in [('edit','base'),('nothink','base'),('edit','nothink')]:
    arows,brows=arms[left]['byid'],arms[right]['byid'];hist=Counter(sum(arows[i])-sum(brows[i]) for i in ids);cont=Counter((av,bv) for i in ids for av,bv in zip(arows[i],brows[i]))
    diff=Fraction(sum(k*v for k,v in hist.items()),4*n)
    need(diff==Fraction(arms[left]['summary']['graded_correct']-arms[right]['summary']['graded_correct'],4*n),'PAIRED_MARGINAL_IDENTITY')
    paired[left+'_minus_'+right]={'graded_accuracy_difference':fraction(diff),'problem_difference_in_correct_count_histogram':{str(k):hist[k] for k in range(-4,5)},'sample_index_contingency':{str(a)+str(b):cont[(a,b)] for a in (0,1) for b in (0,1)},'problems_with_any_correct_only_left':sum(any(arows[i]) and not any(brows[i]) for i in ids),'problems_with_any_correct_only_right':sum(any(brows[i]) and not any(arows[i]) for i in ids),'finite_four_record_coverage_not_ability_boundary':True}
   denominator=arms['edit']['summary']['graded_correct']-arms['base']['summary']['graded_correct'];need(denominator>0,'POSITIVE_PUBLISHED_EDIT_GAIN')
   recovered=Fraction(arms['nothink']['summary']['graded_correct']-arms['base']['summary']['graded_correct'],denominator)
   datasets[dataset]={'arms':{k:v['summary'] for k,v in arms.items()},'paired':paired,'nonthinking_recipe_recovered_fraction_of_published_graded_edit_gain':fraction(recovered),'no_single_factor_thinking_claim':True}
   for i in sorted(ids):csv_rows.append([dataset,i,*[sum(arms[k]['byid'][i]) for k in ('base','edit','nothink')]])
  with (out/'PER_PROBLEM_PAIRED_COUNTS.csv').open('x',newline='') as f:
   writer=csv.writer(f);writer.writerow(['dataset','id','base_correct_of4','edit_correct_of4','nothink_recipe_correct_of4']);writer.writerows(csv_rows)
  result.update(passed=True,datasets=datasets,counts={'input_files':17,'paired_problems':sum(p['datasets'].values()),'graded_sample_records':sum(p['datasets'].values())*3*4,'new_samples':0},decoding_protocols=p['decoding_protocols'],inference_boundary=p['inference_boundary'])
  for f in manifest['files']:
   b=(root/'inputs'/f['path']).read_bytes();need(len(b)==f['bytes'] and digest(b)==f['sha256'],'INPUT_UNCHANGED')
  need(not any(n in sys.modules for n in ('numpy','torch','transformers','scipy','jax')),'NO_NUMERIC_FRAMEWORK')
 except BaseException as e:result.update(passed=False,error=repr(e),traceback=traceback.format_exc())
 result.update(worker_wall_seconds_through_verification=time.monotonic()-started,worker_CPU_seconds_through_verification=time.process_time()-cpu0,peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,cost_scope='Worker samples include input checks and CSV, exclude subsequent RESULT serialization and process teardown; GitHub collection/preparation separate.')
 save(out/'RESULT.json',result);signal.alarm(0)
 print(json.dumps({'passed':result['passed'],'result_bytes':(out/'RESULT.json').stat().st_size,'worker_CPU_seconds':result['worker_CPU_seconds_through_verification'],'worker_wall_seconds':result['worker_wall_seconds_through_verification'],'model_calls':0},sort_keys=True));return 0 if result['passed'] else 1

if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--root',required=True);ap.add_argument('--protocol-sha256',required=True);a=ap.parse_args();sys.exit(main(a))
