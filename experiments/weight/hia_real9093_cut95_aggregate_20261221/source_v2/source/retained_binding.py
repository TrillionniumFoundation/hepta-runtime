"""Bind completed original executions; no arbitrary qualification booleans."""
from io_support import need,decode,digest,read_pin

ELF_SHA='d2297490ebea69fbda179a3ebbdbbf2072c5af1690281a0583608806de6a1712'
QKEY='wsp601614-hia-midpoint-cut-aggregate40-retained-elf-20261221-v2'
PKEY='wsp601614-hia26-real147-projections-20261221-v1'
QPRO='0c1bf1e496e80b71ece49b7eb416736c7150411580527d9ca8b0a9044afd9d7b'
PPRO='de5f7bb3eb22d6966c2f69ee7fdb28b9f3721707c4c6bd41dd7b70a062fbe4d9'
def same(raw,pin):
    need(len(raw)==pin['bytes'] and digest(raw)==pin['sha256'],'full linked retained bytes')
def bind(p):
    q={k:read_pin(v) for k,v in p['qualification_roles'].items()}
    r={k:read_pin(v) for k,v in p['projection_roles'].items()}
    qr=decode(q['result']);ql=decode(q['launch']);qc=decode(q['completion']);qt=decode(q['tool'])
    need(qr['key']==ql['key']==qc['key']==QKEY and qr['protocol_sha256']==ql['protocol_sha256']==QPRO,
         'qualified retained target exact execution identity')
    need(qr['passed']is True and qr['pending']is None and qr['ELF_sha256']==ELF_SHA and
         qr['native_external_imports']==['abort','memset'] and
         qr['exports']==['ip_bitlen64','wsp_midpoint_cut26','wsp_rank_aggregate'],
         'actual full40 qualification and admitted standard libc imports')
    for k,n in [('reference_returns',40),('target_returns',40),('cut_target_returns',24),('aggregate_target_returns',16)]:
        need(qr['counters'][k]==n,'complete actual prior40 '+k)
    need(ql['passed']is True and ql['child_returncode']==0 and ql['raw_wait_status']==0 and ql['forks']==1 and
         ql['full_collection']is True and ql['unknown_execution_prefix']is False and ql['error']is None and
         ql['cleanup_actions']==[] and ql['worker_pending']is None,'real completed prior40 parent')
    need(qc['passed']is True,'prior40 completion passed');same(q['launch'],qc['launch_result'])
    same(q['manifest'],qc['actual_files_manifest'])
    need(qt['completion']['status']=='fulfilled' and qt['completion']['value']['exit_code']==0 and
         decode(qt['completion']['value']['output'].encode())==qc,'authentic root tool observes same40 completion')
    need(digest(q['protocol'])==QPRO,'prior40 exact unchanged protocol')
    need(digest(read_pin(p['elf']))==ELF_SHA and p['elf']['bytes']==71696,'same actual qualified ELF; no build')
    pr=decode(r['result']);pl=decode(r['launch']);pc=decode(r['completion']);pt=decode(r['tool'])
    need(pr['scientific_key']==pl['scientific_key']==pc['scientific_key']==PKEY and
         pr['protocol_sha256']==pl['protocol_sha256']==PPRO==p['prior_projection_protocol_sha256'],
         'same complete prior9093 identity')
    need(pr['passed']is True and pr['all9093_saved_intervals_match']is True and pr['error']is None and
         pr['ending_error']is None and pr['counts']['target_intents']==pr['counts']['target_returns']==9093 and
         pr['counts']['saved_intervals_matched']==9093,'original actual9093 completed counts')
    need(pl['passed']is True and pl['exit_code']==pl['raw_wait_status']==0 and pl['Popen_attempts']==1 and
         pl['worker_started']is True and pl['unknown_execution_prefix']is False and pl['error']is None and
         pl['collection_error']is None and pl['ordinary_cleanup_signals']==[], 'successful original9093 parent')
    need(pc['passed']is True and pc['collection_complete']is True,'original9093 complete collection')
    same(r['launch'],pc['launch_result']);same(r['manifest'],pc['output_manifest'])
    obs=pt['terminal'];need(obs['exit_code']==0,'authentic prior9093 outer exit0')
    text=decode(obs['output'].encode());need(text['passed']is True,'outer prior9093 success');same(r['completion'],text['completion'])
    mf=decode(r['manifest']);need(mf['all_bytes_verified']is True and mf['file_errors']=={},'prior complete physical manifest')
    same(r['result'],mf['files']['scientific/RESULT.json']);same(r['catalog'],mf['files']['scientific/CATALOG.bin'])
    same(r['profile'],mf['files']['scientific/PROFILE.json'])
    for i in range(5):same(r['frames_%02d'%i],mf['files']['scientific/FRAMES%02d.bin'%i])
    need(digest(r['protocol'])==PPRO,'prior9093 frozen provenance without replay')
    need(pr['evidence_before_result']['poisoned_streams']=={} and pr['evidence_before_result']['open_failures']=={} and
         pr['evidence_before_result']['close_errors']==[],'no incomplete prior native projection prefix')
    outer=decode(read_pin(p['all147_outer_tool']));physical=read_pin(p['all147_physical_manifest'])
    need(outer['terminal']['exit_code']==0,'original all147 root terminal')
    op=decode(outer['terminal']['output'].encode())
    need(op['overall_passed']is True and op['child_returncode']==0 and op['new_child_launch_attempts']==1 and
         op['unknown_launch_or_terminal_outcome']is False,'original single all147 completion')
    same(physical,op['manifest'])
    census=decode(read_pin(p['range_census']))
    need(census['all_saved_nonconstant_inputs_within_qualified_cut_domain']is True and
         census['rejected_saved_rows']==[] and census['counts']['projection_rows']==9093 and
         census['counts']['kind_1']==8901 and census['counts']['kind_3']==192 and census['counts']['kind_4']==21212,
         'explicit saved-word range census, independently rechecked by new plan')
    # Restore every20 producer role from the exact prior9093 protocol map by SHA,
    # allowing only a new physical recovery path, never a substituted dataset.
    pp=decode(r['protocol'])
    need(set(pp['data_pins'])==set(p['dataset_roles']),'same twenty original roles')
    for name,pin in p['dataset_roles'].items():
        need((pin['bytes'],pin['sha256'])==(pp['data_pins'][name]['bytes'],pp['data_pins'][name]['sha256']),
             'same original producer role '+name)
    return {'retained_ELF_sha256':ELF_SHA,'qualified40_key':QKEY,'projection9093_key':PKEY,
            'new_midpoint_reference_projection_oracle_compiler_calls':0,
            'projection_output_reuse_requires_new_actual_cut_full480B_identity':True,
            'original_cloud_UNKNOWN_unchanged':True,'no_current_Actor_or_model_value_claim':True}
