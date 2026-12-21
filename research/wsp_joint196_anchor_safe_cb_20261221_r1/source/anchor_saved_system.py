"""Prepared anchor-safe subset. No import or constructor is run in preparation."""
from pathlib import Path
import gzip
import json
from saved_bytes_io import need, pinned, sha
from concat_saved_system import SavedSystem, comparison_row
LAWS=('learned','independent')

def retained_sign(pair):
    need(isinstance(pair,list) and len(pair)==2 and all(isinstance(x,str) for x in pair),'saved rational pair')
    n,d=int(pair[0],16),int(pair[1],16)
    need(hex(n)==pair[0] and hex(d)==pair[1] and d>0,'saved signed numerator and positive denominator')
    return (n>0)-(n<0)

class AnchorSafeSystem(SavedSystem):
    def __init__(self,event_root,protocol,counts):
        super().__init__(event_root,protocol,counts)
        self.event_root=event_root
        root=Path(protocol['safe_evidence_root'])
        raw=pinned(root,protocol['safe_result']);result=json.loads(raw)
        owner=json.loads(pinned(root,protocol['safe_owner']))
        need(owner['passed'] is True and owner['worker_result']=={'bytes':len(raw),'sha256':sha(raw)}
             and result['status']=='COMPLETE' and result['protocol_sha256']==protocol['prior_B_protocol_sha256'],'original B terminal binding')
        need(raw==pinned(event_root,protocol['prior_B_result']),'same original B result')
        need(len(protocol['safe_world_inputs'])==len(result['world_artifacts'])==177,'complete saved safety closure')
        self.safe_bits=[]
        for wi,world in enumerate(self.worlds):
            item=world['item'];identity=protocol['safe_world_inputs'][wi]
            need(identity['path']=='run/worlds/world_%03d.private.json.gz'%wi
                 and result['world_artifacts'][wi]=={'world':wi,'artifact':{'bytes':identity['bytes'],'sha256':identity['sha256']}},'per-world original pin')
            val=json.loads(gzip.decompress(pinned(root,identity)))
            need(val['world']==wi and val['states']==item['states'] and val['root']==item['root']
                 and val['baseline']==item['baseline'] and val['domain']==item['domain']
                 and val['baseline_model_sha256']==result['baseline_model_sha256'][item['baseline']]
                 and len(val['rows'])==item['states'],'complete original baseline/world identity')
            for field,role in (('world_input','world_role'),('values_input','values_role'),('forward_input','forward_role')):
                need(val[field]==self.pins[item[role]],'original safety input identity')
            bits=[]
            for si,row in enumerate(val['rows']):
                a=world['actions'][si];mask=world['masks'][si];safe=row['safe_actions']
                need(row['state']==si and row['baseline_action']==a,'original anchor identity')
                need(isinstance(safe,list) and safe==sorted(set(safe))
                     and all(type(j)is int and 0<=j<6 and mask[j] for j in safe) and a in safe,'legal safe set and baseline')
                need(set(row['advantages'])==set(LAWS),'the two original laws')
                signs={}
                for law in LAWS:
                    values=row['advantages'][law];need(len(values)==6,'six saved positions');signs[law]=[]
                    for j,v in enumerate(values):
                        if not mask[j]:
                            need(v is None,'illegal position absent');signs[law].append(None)
                        else:
                            signs[law].append(retained_sign(v));counts['saved_advantage_sign_checks']+=1
                    need(signs[law][a]==0,'baseline advantage zero');counts['saved_baseline_zero_sign_checks']+=1
                need(safe==[j for j in range(6) if mask[j] and all(signs[law][j]>=0 for law in LAWS)],'saved safe set exact sign intersection')
                bit=sum(1<<j for j in safe);bits.append(bit);counts['safe_state_records_bound']+=1
                counts['anchor_unsafe_comparisons_expected']+=sum(bool(mask[j] and not (bit&(1<<j))) for j in range(6))
            self.safe_bits.append(bits);counts['safe_world_files_bound']+=1
        need(counts['safe_state_records_bound']==76522 and counts['safe_world_files_bound']==177
             and counts['saved_advantage_sign_checks']==573302 and counts['saved_baseline_zero_sign_checks']==153044,'complete retained sign accounting')
        need(counts['anchor_unsafe_comparisons_expected']<=210129,'original comparison upper bound')
        self.total_rows=counts['anchor_unsafe_comparisons_expected']+299

    def rows(self):
        for wi,world in enumerate(self.worlds):
            for si,a in enumerate(world['actions']):
                hidden,scores=self.state_words(wi,si)
                for j,legal in enumerate(world['masks'][si]):
                    if legal and not (self.safe_bits[wi][si]&(1<<j)):
                        yield comparison_row(wi,si,a,j,hidden,scores)
        yield from self.normalization

    def row_at(self,index):
        row=super().row_at(index);wi,si,a,j=row.descriptor
        if wi>=0:need(not (self.safe_bits[wi][si]&(1<<j)),'compiled action is unsafe in frozen input')
        return row

    def check_inputs_after(self):
        super().check_inputs_after();root=Path(self.protocol['safe_evidence_root'])
        for identity in [self.protocol['safe_result'],self.protocol['safe_owner']]+self.protocol['safe_world_inputs']:
            pinned(root,identity);self.counts['safe_evidence_pins_after']+=1
        for identity in self.protocol['retained_FB_evidence'].values():
            pinned(self.event_root,identity);self.counts['retained_FB_evidence_pins_after']+=1

