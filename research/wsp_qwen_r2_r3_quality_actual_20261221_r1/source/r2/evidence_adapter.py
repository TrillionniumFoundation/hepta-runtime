"""All-eight-cell authentication; never decode prefixes."""
import io,zipfile
from evidence_io import need,parse,sha,ident,pointer,zip_inventory,verify_row
from formal_evidence import STUDY,active_cell,bound_protocol,final_evidence
FIELDS={'ordinal','state','reason','outcome_pin','outcome_pointer','protocol_pin','launcher_pin','slot_manifest_pin','binding_pin','submitted_pin','official_terminal_pin','transport_pin','artifact_pins'}
FOUNDATION={'source_protocol_verified','runtime_identity_verified','public_input_cache_verified','full_model_load_word_identity_verified','active_arm_word_identity_verified'}
def inspect_all(reader,p):
    raw=reader.read(p['common_pin'],262144);common=parse(raw)
    need(common['schema']=='hepta.qwen.streamed.common.v1' and common['study_key']==STUDY and common['status']=='FROZEN_APPROVED','FROZEN_COMMON')
    source=reader.read(p['producer_worker_pin'],262144);template=reader.read(p['producer_owner_template_pin'],262144)
    need(common['protocol_template']['worker_sha256']==sha(source) and common['protocol_template']['owner_template_sha256']==sha(template),'PRODUCER_PINS')
    index=reader.json(p['evidence_index_pin'],2<<20)
    need(set(index)=={'schema','study_key','cells'} and index['schema']=='hepta.qwen.r2.grading.evidence-index.v1' and index['study_key']==STUDY and len(index['cells'])==8,'FIXED_INDEX')
    slots=[];reports=[];counts={'cells_seen':0,'formal_terminal_cells':0,'ZIP_archives_verified':0,'ZIP_members_hashed':0,'original_ROW_files_contract_verified':0,'tokenizer_decode_calls':0,'model_calls':0,'grading_calls_in_adapter':0}
    for n,c in enumerate(index['cells']):
        need(set(c)==FIELDS and c['ordinal']==n and c['state'] in ('NOT_DISPATCHED','DISPATCHED_UNRESOLVED','TERMINAL_VERIFIED') and type(c['reason']) is str and len(c['reason'])<=4096,'CELL_SCHEMA')
        a=active_cell(n);outcome=pointer(reader.json(c['outcome_pin'],8<<20),c['outcome_pointer'])
        if 'ordinal' in outcome:need(outcome['ordinal']==n,'OUTCOME_ORDINAL')
        if 'event_key' in outcome:need(outcome['event_key']==a['event_key'],'OUTCOME_EVENT')
        r={'ordinal':n,'active_cell':a,'index_state':c['state'],'availability_reason':c['reason'],'outcome_pin':c['outcome_pin'],'outcome_pointer':c['outcome_pointer'],'original_controller_outcome':outcome,'whole_cell_science_complete':False,'restoration_verified':None,'qualification_eligible':None,'authenticated_complete_ROW_count':0}
        ss=[{'arm':a['arm'],'batch_id':a['batch_id'],'batch_row':i,'seed':a['seed'],'ordinal':n,'question_index':a['question_indices'][i],'status':'QUALITY_UNKNOWN_UNSCORED','availability_reason':c['reason'],'original_complete_response_verified':False,'whole_cell_science_complete':False,'restoration_verified':None,'response_locator':None} for i in range(4)]
        counts['cells_seen']+=1
        if c['state']!='TERMINAL_VERIFIED':
            need(c['artifact_pins']=={} and all(c[k] is None for k in ('submitted_pin','official_terminal_pin','transport_pin')),'PREFIX_NOT_PROMOTED')
            if c['state']=='NOT_DISPATCHED':
                need(outcome.get('status') in ('NOT_DISPATCHED_DEPENDENCY_OR_RESOURCE_FAILED','PREALLOCATION_MANAGED_UNIT_REJECTED') and outcome.get('actual_model_forward_calls',outcome.get('model_calls'))==0,'NOT_DISPATCHED_EVIDENCE')
            else:
                need(outcome.get('status') in ('FAILED_OR_UNKNOWN_PRESERVED','UNKNOWN_AFTER_DISPATCH_INTENT','OWNER_OUTPUT_FAILED_EFFECTS_UNKNOWN'),'UNKNOWN_EVIDENCE')
            reports.append(r);slots.extend(ss);continue
        q,a,provider=bound_protocol(reader,c,common,ident(raw),source,template)
        bodies,owner,worker,terminal,transport,tail=final_evidence(reader,c,q,a,provider)
        counts['formal_terminal_cells']+=1
        r.update(provider_terminal_state=terminal['state'],original_owner_status=owner['status'],original_worker_status=worker['status'],scientific_outcome=owner.get('scientific_outcome'),owner_tail_acceptance_verified=tail,restoration_verified=owner.get('restoration_verified'),qualification_eligible=owner.get('eligibility',{}).get('qualification_eligible'),whole_cell_science_complete=worker.get('status')=='COMPLETE_ONE_FIXED_CELL_GENERATION',final_counts=owner.get('actual_counts','UNKNOWN_NOT_ZERO'),original_worker_result_pin=c['artifact_pins']['QWEN_CELL_RESULT.json'],original_owner_pin=c['artifact_pins']['QWEN_CELL_OWNER.json'],source_result_status_not_reclassified=True,formal_terminal_pin=c['official_terminal_pin'],transport_pin=c['transport_pin'])
        consume_zip(reader,c,q,a,bodies,owner,transport,r,ss,counts,source)
        reports.append(r);slots.extend(ss)
    need(len(slots)==32,'ALL_32_SLOTS')
    return slots,reports,counts

def consume_zip(reader,c,q,a,bodies,owner,transport,r,ss,counts,source):
    with zipfile.ZipFile(io.BytesIO(bodies['QWEN_CELL_EVIDENCE.zip'])) as z:
        inv=zip_inventory(z);counts['ZIP_archives_verified']+=1;counts['ZIP_members_hashed']+=len(inv)
        need(inv==transport['zip_members'],'ZIP_MATCHES_COLLECTOR')
        names=['payload/outputs/%s_BATCH_%d_ROW_%d.json'%(a['arm'],a['batch_id'],i) for i in range(4)]
        found=[n for n in inv if '/outputs/' in n and '_ROW_' in n and n.endswith('.json')]
        need(set(found)<=set(names),'NO_OTHER_ROWS')
        available=all(n in inv for n in ('payload/outputs/SOURCE.py','payload/outputs/PROTOCOL.json'))
        if available:
            need(z.read('payload/outputs/SOURCE.py')==source and z.read('payload/outputs/PROTOCOL.json')==reader.read(c['protocol_pin'],262144),'ORIGINAL_SOURCE_PROTOCOL')
        else:need(not found,'ROWS_WITHOUT_ORIGINAL_PRODUCER')
        name='payload/outputs/FOUNDATION_BEFORE_GENERATION.json'
        f=parse(z.read(name)) if name in inv else None
        qualified=bool(available and f is not None and owner.get('pre_generation_foundation',{}).get('verified') is True)
        if qualified:
            need(f['schema']=='hepta.qwen.generation_foundation.v1' and f['event_key']==a['event_key'] and f['active_cell']==a and f['worker_sha256']==q['worker_sha256'] and set(f['qualification'])==FOUNDATION and all(v is True for v in f['qualification'].values()) and f['counts']['model_forward_started']==0 and f['counts']['generation_calls_started']==0 and f['counts']['model_constructions_completed']==1,'ORIGINAL_PREGENERATION_QUALIFICATION')
            need(owner['pre_generation_foundation']['file']=={'bytes':inv[name]['size'],'sha256':inv[name]['sha256']},'FOUNDATION_FILE')
        r['original_pre_generation_qualification_verified']=qualified;widths=set()
        for i,name in enumerate(names):
            slot=ss[i]
            slot.update(whole_cell_science_complete=r['whole_cell_science_complete'],restoration_verified=r['restoration_verified'],qualification_eligible=r['qualification_eligible'],provider_terminal_state=r['provider_terminal_state'],original_owner_status=owner['status'],owner_tail_acceptance_verified=r['owner_tail_acceptance_verified'])
            if name not in inv:
                slot['availability_reason']='NO_COMPLETE_ORIGINAL_ROW; EOS/token prefixes are not decoded or graded';continue
            if not qualified:
                slot['availability_reason']='ORIGINAL_ROW_WITHOUT_VERIFIED_PREGENERATION_QUALIFICATION';continue
            raw=z.read(name);row=verify_row(raw,a,i,q['tokenizer_special_tokens']['eos_token_id'])
            widths.add(len(row['generated_token_ids_including_EOS'])+row['returned_padding_tokens'])
            slot.update(status='ORIGINAL_COMPLETE_ROW_VERIFIED_UNSCORED',availability_reason='Original ROW in authenticated terminal ZIP',original_complete_response_verified=True,finish_reason=row['finish_reason'],response_locator={'archive_pin':c['artifact_pins']['QWEN_CELL_EVIDENCE.zip'],'member':name,**ident(raw),'active_cell':a,'batch_row':i,'eos_token_id':q['tokenizer_special_tokens']['eos_token_id']})
            counts['original_ROW_files_contract_verified']+=1;r['authenticated_complete_ROW_count']+=1
        need(len(widths)<=1,'ONE_RETURNED_BATCH_WIDTH')
