"""Project independently saved mechanism aggregates; no new scientific calls."""
import argparse,hashlib,json
from pathlib import Path
def load(p):return json.loads(p.read_bytes())
def pin(p):
 raw=p.read_bytes();return {'name':p.name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser()
 for k in ['source','process','out']:p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();s=a.source;o=a.out
 receipt=load(s/'RECEIPT.json');assert receipt['status']=='PASS'and receipt['fit_calls']==receipt['Actor_calls']==receipt['fresh_DP_calls']==receipt['selection_calls']==0
 aliases=load(s/'ALIAS_REFINEMENT.json');ranks=load(s/'RANK_AND_OBJECTIVE_CONTEXT.json');groups=load(s/'ROOT_MECHANISM_GROUPS.json');process=load(a.process/'PROCESS_RECEIPT.json')
 data={'schema':'hepta.q147.postfreeze-mechanism-public.v1','scope':'postfreeze descriptive projection; no causal attribution and no reselection','all177_already_exposed':True,'selected':'parent','root_arm_law_rows':receipt['root_arm_law_rows'],'grouped_category_rows':receipt['grouped_category_rows'],'alias_refinement':aliases,'rank_and_objective_context':ranks,'groups':[{k:v for k,v in x.items()if not k.endswith('_exact')}for x in groups],'interpretation':receipt['interpretation'],'cost':{k:process[k]for k in ['returncode','wall_seconds','CPU_seconds','peak_RSS_KiB','fit_Actor_DP_calls']},'source_pins':[pin(s/n)for n in ['ROOT_MECHANISM_GROUPS.json','ROOT_MECHANISM_GROUPS.csv','ALIAS_REFINEMENT.json','RANK_AND_OBJECTIVE_CONTEXT.json','RECEIPT.json']]+[pin(a.process/'PROCESS_RECEIPT.json'),pin(Path(__file__))]}
 with(o/'POSTFREEZE_MECHANISM_SUMMARY.public.json').open('x',encoding='utf-8')as f:json.dump(data,f,ensure_ascii=False,indent=2,sort_keys=True);f.write('\n')
 with(o/'ROOT_MECHANISM_GROUPS.csv').open('xb')as f:f.write((s/'ROOT_MECHANISM_GROUPS.csv').read_bytes())
 print(json.dumps({'projected':True,'fit_Actor_DP_calls':0,'new_selection':False}))
if __name__=='__main__':main()
