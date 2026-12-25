# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New owner-bound complete-policy family; unchanged numerical Q32 kernel."""
from fractions import Fraction
import json
from pathlib import Path
import sys
from bundle_contract import LAWS, POLICIES, SCOPE, canonical, digest, pin
from selector_contract import Q, decode_parameter
import mixture_boxes
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'ndu_budget'))
import budget_contract as budget


class QualityAuthority:
    def __init__(self,bundle,native):
        self.bundle,self.native=bundle,native

    def wire(self,law,parameter):
        if law not in LAWS:
            raise ValueError('closed pair of frozen laws required')
        b=self.bundle
        k=decode_parameter(parameter)
        evidence=json.loads(b.data['Q32_EVIDENCE.private.json'])
        m=evidence['models'][law]
        if evidence['grid']!=Q or evidence['source_policy_hashes']!=POLICIES:
            raise ValueError('whole-policy evidence identity mismatch')
        box=mixture_boxes.box(m,k,Q)
        baseline={('cvar'if n=='CVaR'else n):[Fraction(v,budget.SCALE)for v in pair]
                  for n,pair in m['parent'].items()}
        candidate={('cvar'if n=='CVaR'else n):[Fraction(v,budget.SCALE)for v in pair]
                   for n,pair in box.items()}
        candidate.update(sha256=pin(parameter)['sha256'],edit_cost=[Fraction(0),Fraction(0)],flags=7)
        policy=b.science['numeric_policy']
        policy_sha=budget.digest({'protocol_sha256':pin(b.data['SCIENCE_PROTOCOL.json'])['sha256'],
            'numeric_policy':policy})
        law_sha=budget.digest({'world_sha256':b.science['world_sha256'],'name':law,
            'known_law_used_for_design':True,'risk':'loss-CVaR95 of complete saved root law',
            'PMFS':{name:identity for name,identity in b.science['PMFS'].items()if name.startswith(law+'_')}})
        raw=budget.pack(policy,baseline,[candidate],policy_sha256=policy_sha,
            evidence_sha256=budget.digest(evidence),parent_sha256=POLICIES['e6'],law_sha256=law_sha)
        if k==b.k and raw!=b.data[law+'.budget_input.bin']:
            raise ValueError('primary evidence reconstruction differs from original frozen wire')
        return raw

    def validate(self,binding,parameter):
        expected={'schema','owner','bundle','operation','generation','epoch','parent_generation',
            'parent_parameter','candidate_parameter','scope','implementation'}
        if set(binding)!=expected or binding['schema']!='hepta-root-lottery-quality-binding-v1':
            raise ValueError('closed new owner binding required')
        if binding['scope']!=SCOPE or binding['bundle']!=self.bundle.sha256 or binding['candidate_parameter']!=pin(parameter):
            raise ValueError('parameter, domain or complete closure binding mismatch')
        self.bundle.reload()
        audit=json.loads(self.bundle.data['SCIENCE_AUDIT.json'])
        if not audit['passed'] or audit['source_result_sha256']!=pin(self.bundle.data['SCIENCE_RESULT.json'])['sha256']:
            raise ValueError('independent original evidence audit missing')
        rows=[]
        for law in LAWS:
            raw=self.wire(law,parameter)
            code,expected=budget.reference(raw,budget.OUT_HEADER+budget.OUT_ROW)
            if code:
                raise ValueError('evidence outside existing bounded numeric profile')
            output,receipt=self.native.call('numeric',raw,expected,0)
            decoded=budget.decode(output)
            if decoded['rows'][0]['candidate_sha256']!=pin(parameter)['sha256']:
                raise ValueError('native result names a different control parameter')
            rows.append({'law':law,'decoded':decoded,'native':receipt})
        self.bundle.reload()
        return {'schema':'hepta-root-lottery-owner-bound-quality-v1','binding':binding,
            'binding_sha256':digest(binding),'accepted':all(r['decoded']['selected_index']==1
                and r['decoded']['rows'][0]['rejection_bits']==0 for r in rows),
            'laws':rows,'scope':SCOPE,'quality_reference':'complete original E6 policy',
            'rollback_parent':'complete support-safe policy at k=0; not E6',
            'science_result':pin(self.bundle.data['SCIENCE_RESULT.json']),
            'science_audit':pin(self.bundle.data['SCIENCE_AUDIT.json']),
            'physical_compute_price':'unknown','lottery_overhead':'unpriced',
            'fresh_confirmation':False,'production_adoption':False}
