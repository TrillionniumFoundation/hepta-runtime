"""Posthoc descriptive projection of saved grade metadata; never regrade or decode."""
import hashlib,json,time
from pathlib import Path
import argparse
_parser=argparse.ArgumentParser()
_parser.add_argument('--saved-score-journal',type=Path,required=True)
_parser.add_argument('--output-directory',type=Path,required=True)
_args=_parser.parse_args()
ROOT=_args.output_directory
p=_args.saved_score_journal
start,cpu=time.monotonic(),time.process_time();raw=p.read_bytes()
rows=[json.loads(x) for x in raw.splitlines()]
assert len(rows)==32 and all(x['status']=='GRADED' and type(x['correct'])is bool and type(x['lenient_correct'])is bool for x in rows)
arms=('base','published_edit','layer15_only','layer19_only');by={};totals={}
for a in arms:
 selected=[x for x in rows if x['arm']==a];assert len(selected)==8
 buckets={}
 for r in selected:
  reason=r['finish_reason'];assert type(reason)is str
  for d,k in [(buckets,reason),(totals,reason)]:
   v=d.setdefault(k,{'rows':0,'primary_correct':0,'lenient_correct_secondary':0})
   v['rows']+=1;v['primary_correct']+=int(r['correct']);v['lenient_correct_secondary']+=int(r['lenient_correct'])
 by[a]=buckets
source=Path(__file__).read_bytes()
out={'schema':'hepta.qwen.r3.finish-grading.posthoc-descriptive.v1',
 'analysis_status':'POSTHOC_DESCRIPTIVE_ONLY','changes_to_original_primary_or_denominators':False,
 'source_grade_journal_pin':{'path':str(p),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},
 'source_pin':{'path':str(Path(__file__).resolve()),'bytes':len(source),'sha256':hashlib.sha256(source).hexdigest()},
 'arms':by,'totals':totals,'new_grader_author_model_decode_calls':0,'original_response_text_reads':0,
 'interpretation_limit':'Association of saved finish reason with saved scores only; no new significance test, causal mediation, alternate selected endpoint, or general reasoning claim.',
 'CPU_seconds_through_summary':time.process_time()-cpu,'wall_seconds_through_summary':time.monotonic()-start}
dest=ROOT/'QWEN_R3_FINISH_SCORE_DESCRIPTIVE.json'
with dest.open('x') as f:json.dump(out,f,ensure_ascii=False,sort_keys=True,indent=2);f.write('\n')
print(json.dumps(out,ensure_ascii=False,indent=2))

