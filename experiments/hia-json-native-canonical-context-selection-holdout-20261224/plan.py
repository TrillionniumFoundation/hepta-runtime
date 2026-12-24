"""Read-only source experiment selector; never launches native code."""
from pathlib import Path
import hashlib,json,sys
CONTEXTS=('short','ascii','escaped','unicode','mixed','numeric','integer','quarter','sorting')
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def make_plan(quarter_receipt,ascii_receipt):
 q=json.loads(Path(quarter_receipt).read_bytes());a=json.loads(Path(ascii_receipt).read_bytes())
 assert q['actual_timed_calls']==a['actual_timed_calls']==65520 and set(q['summary'])==set(a['summary'])==set(CONTEXTS)
 chosen={}
 for c in CONTEXTS:
  x,y=q['summary'][c],a['summary'][c]
  assert x['pairs']==y['pairs']==21
  quarter=x['paired_speedup']>1.10 and x['candidate_wins_old']>=18
  ascii_context=y['paired_speedup']>1.10 and y['candidate_wins_old']>=18 and (quarter or x['paired_speedup']>=.95)
  chosen[c]='ascii' if ascii_context else ('quarter' if quarter else 'staged')
 return {'schema':'hepta.runtime.audit.canonical-context-source-selection.v1','scope':'offline source suggestion only','target':'x86_64-unknown-linux-gnu','raw_max':43689,'stage_min_formula':'24*raw+24','calibration':{'quarter':sha(quarter_receipt),'ascii':sha(ascii_receipt)},'selection':chosen,'installed_dispatch':False,'production':False}
def suggest(plan,context,raw_bytes,stage_bytes,target):
 if target!=plan['target'] or context not in plan['selection']:return None
 if type(raw_bytes) is not int or type(stage_bytes) is not int or not 0<=raw_bytes<=plan['raw_max'] or not 24*raw_bytes+24<=stage_bytes<=1<<20:return None
 return plan['selection'][context]
if __name__=='__main__':
 plan=make_plan(*sys.argv[1:3]);Path(sys.argv[3]).write_text(json.dumps(plan,sort_keys=True,indent=2)+'\n')
