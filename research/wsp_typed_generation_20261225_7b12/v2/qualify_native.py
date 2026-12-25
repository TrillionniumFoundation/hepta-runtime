# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original HIA admission, 226 finite cases, ten owned scalar calls."""
import json
from pathlib import Path

from generation_contract import TARGET, reference
from native_generation_bridge import (NativeGenerationBridge, initialize_origin,
                                      NAMESPACE, SLOT, COMPILER)
from snapshot_contract import need, pin
from owned_patch_bridge import digest
from qualification_support import encoded, fresh_file

BUDGET = {'max_candidates':1, 'max_total_wall_ms':90000,
          'max_native_wall_ms':5000, 'max_memory_bytes':'536870912'}


def run(root, compiler_files, protocol_pin, implementation_sha256, evidence):
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_contract import catalog, validate, WORKLOAD_SCHEMA
    from tools.hia_agent_native_qualification import ToolClient, Session

    root = Path(root)
    source = (root / 'generation.hia').read_bytes()
    workload = json.loads((root / 'WORKLOAD.json').read_bytes())
    tags = json.loads((root / 'CASE_TAGS.json').read_bytes())
    validate(workload, WORKLOAD_SCHEMA, 'workload')
    need(len(tags) == len(workload['cases']) == 226, 'complete fixed workload count differs')
    # This is a separate Python semantic check, never substituted for HIA.
    need(all(reference(c['arguments']) == c['expected']['values'][0] for c in tags),
         'independent finite table and host contract disagree')
    evidence.check('independent_226_case_table_agrees_with_host_contract', True)
    service = HIAAgentService(evidence.root / 'native_service', artifact_roots=(str(evidence.root),))
    stream = (evidence.root / 'TOOL_JOURNAL.private.jsonl').open('xb')
    def journal(record):
        raw=encoded(record)
        need(len(raw) <= 4*1024**2, 'bounded original tool event required')
        stream.write(raw);stream.flush()
        import os
        os.fsync(stream.fileno())
    try:
        origin=initialize_origin(service, compiler_files, protocol_pin)
        client=ToolClient(service.call,validate=False,journal=journal)
        class BoundWorkloadSession(Session):
            def artifact(self,value):
                if value is not workload:
                    return super().artifact(value)
                raw=(root / 'WORKLOAD.json').read_bytes()
                path=evidence.root / 'FORMAL_WORKLOAD.json'
                fresh_file(path,raw)
                return self.client.result('hia_artifact',self.arguments(context=False,
                    artifact_profile=self.profiles['artifact'],source={'kind':'path','path':str(path),
                    'expected_sha256':pin(raw)['sha256'],'max_bytes':len(raw)}))['artifact']
        session=BoundWorkloadSession(client,prefix=NAMESPACE)
        session.freeze(workload,budget=dict(BUDGET))
        candidate=session.import_program(source.decode(),format='hia-asm.v1')
        core=session.verify(candidate)
        need([r['claim'] for r in core['checks']]==['core_admission']
             and all(r['status']=='proved' for r in core['checks']), 'Core admission failed')
        build=session.emit(candidate,receipts=[core['verification_receipt']])
        encoding=session.encoding(candidate,build)
        need([r['claim'] for r in encoding['checks']]==['encoding_check']
             and all(r['status']=='proved' for r in encoding['checks']), 'encoding check failed')
        receipts=[core['verification_receipt'],encoding['verification_receipt']]
        evidence.state['formal_native_calls']=[0,452]
        evidence.state['formal_VM_calls']=[0,452]
        with evidence.phase('FORMAL_FINITE_EVALUATION',{'native_calls':[0,452],'VM_calls':[0,452]}):
            result=session.evaluate(build,build,receipts=receipts)
            evidence.artifact('FORMAL_EVALUATION.private.json',result)
            need(result['outcome']=='unchanged' and result['termination_confirmed'] is True
                 and result['planned_workload_complete'] is True,'formal workload is incomplete')
            measurements=session.read_json(result['measurements'])
            evidence.artifact('FORMAL_MEASUREMENTS.private.json',measurements)
            need(len(measurements['observations'])==226 and all(
                row[label+'_native']['mismatch'] is False
                for row in measurements['observations'] for label in ('baseline','candidate')),
                'finite native observations differ')
            need(all(measurements['reference_runs'][label]['status']=='returned'
                and measurements['reference_runs'][label]['report']['complete'] is True
                and len(measurements['reference_runs'][label]['report']['observations'])==226
                for label in ('baseline','candidate')), 'finite VM observations are incomplete')
            evidence.state['formal_native_calls']=[452,452]
            evidence.state['formal_VM_calls']=[452,452]
        adoption=client.result('hia_adopt',session.arguments(target_slot=SLOT,
            expected_current={'generation':'0','epoch':'0'},candidate_artifact=build['native_artifact'],
            evaluation_receipt=result['evaluation_receipt'],verification_receipts=receipts))
        qualification={'slot':SLOT,'current':adoption['current'],'artifact':adoption['active_artifact'],
            'context':session.context,'source':pin(source),'compiler':COMPILER,'origin':origin,
            'core_receipt':receipts[0],'encoding_receipt':receipts[1],
            'evaluation_receipt':result['evaluation_receipt'],'adoption_receipt':adoption['adoption_receipt']}
        evidence.artifact('CODE_QUALIFICATION.private.json',qualification)
        bridge=NativeGenerationBridge(service,compiler_root=root/'compiler_4c1b7b87',
            compiler_files=compiler_files,source=source,qualification=qualification,
            protocol=protocol_pin,implementation_sha256=implementation_sha256)
        wanted=['phase_1_0','phase_2_1','phase_3_2','phase_4_2','phase_5_3',
                'phase_6_0','phase_7_4','facts_1_2','bad_current_'+str(1<<63),'counter_1_0']
        lookup={r['tag']:r for r in tags}
        frozen_binding=digest({'fixture_owner':NAMESPACE,'purpose':'control-proposal-only',
                               'model_quality_or_publication':False})
        saved={}
        for n,tag in enumerate(wanted):
            case=lookup[tag]
            evidence.state['owned_native_calls_bounds']=[n,n+1]
            with evidence.phase('OWNED_CONTROL_'+str(n),{'native_calls':[0,1],'model_calls':[0,0]}):
                reply=bridge.propose(case['arguments'],request_id='owned-'+str(n),
                    request_sha256=digest(case),owner_sha256=frozen_binding)
                need(reply['native_response']['values']==case['expected']['values']
                     and reply['new_native_calls']==1, 'owned native control proposal differs')
                evidence.artifact('OWNED_CONTROL_'+str(n)+'.private.json',reply)
                saved[tag]=reply
                evidence.state['owned_native_calls_completed']=n+1
                evidence.state['owned_native_calls_bounds']=[n+1,n+1]
        for n in (0,9):
            case=lookup[wanted[n]]
            with evidence.phase('OWNED_REPLAY_'+str(n),{'native_calls':[0,0]}):
                replay=bridge.propose(case['arguments'],request_id='owned-'+str(n),
                    request_sha256=digest(case),owner_sha256=frozen_binding)
                need(replay['terminal_replay'] is True and replay['new_native_calls']==0
                     and replay['native_response']==saved[wanted[n]]['native_response'],
                     'original terminal replay differs')
        observed=bridge.observe()
        evidence.artifact('ORIGINAL_OWNER_OBSERVATION.private.json',observed)
        closed=bridge.detach()
        evidence.artifact('ORIGINAL_OWNER_CLOSED.private.json',closed)
        need(closed['closed'] is True and not closed['active'] and not closed['blocked'],
             'original code owner did not close completely')
        evidence.state['native_bridge_host_guard_costs']=bridge.cost
        evidence.check('formal_and_owned_native_values',True,
            {'finite_cases':226,'formal_native_calls':452,'formal_VM_calls':452,
             'owned_native_calls':10,'completed_replays_without_new_native':2,
             'model_publications':0,'universal_lowering_refinement_claimed':False})
        return {'completed':True,'native_calls':462,'VM_calls':452,
                'original_owner_closed':True,'model_calls':0,'model_publications':0}
    finally:
        stream.flush();stream.close()
        # Closing the connection preserves all original pending rows; it never
        # invents termination or force-releases an unresolved owned lease.
        service.close()
