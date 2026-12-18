"""Bind prior certificates and exact saved bytes; no numerical screen or model."""
from pathlib import Path
import struct
from io_support import need,sha,parse,stable_read,pin_read
from phase2_codec import checkpoint


class Reader:
    def __init__(self,root):self.root=root;self.ledger=[]
    def absolute(self,pin,limit=16<<20):
        raw=stable_read(pin['path'],min(limit,pin['bytes']))
        need((len(raw),sha(raw))==(pin['bytes'],pin['sha256']),'absolute source pin '+pin['path'])
        self.ledger.append(pin);return raw
    def relative(self,root,pin,limit=16<<20):
        raw=pin_read(root,pin,limit)
        self.ledger.append({'path':str(root/pin['path']),'bytes':len(raw),'sha256':sha(raw)})
        return raw
    def local(self,name):return stable_read(self.root/name,1<<20)
    def json(self,name):return parse(self.local(name))


def manifest(raw):
    pins={}
    for pin in parse(raw)['files']:
        rel=Path(pin['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in pins,'unique contained manifest path')
        pins[str(rel)]=pin
    return pins


def lineage(p,read):
    g=read.json('GAMMA_STAGE1_RESULT.json');gs=read.json('GAMMA_STAGE1_SUPERVISOR.json')
    gp=read.local('GAMMA_STAGE1_PROTOCOL.json')
    need(g['passed'] is True and gs['passed'] is True and gs['exit_code']==0,'completed gamma34 stage1')
    need(gs['result_sha256']==sha(read.local('GAMMA_STAGE1_RESULT.json')) and gs['result']==g,'gamma34 exact result linkage')
    need(gs['protocol_sha256']==sha(gp)==p['stage1_protocol_sha256'],'gamma34 prior protocol identity')
    need(g['kernel_sha256']==p['kernel']['sha256'] and g['kernel_bytes']==p['kernel']['bytes'],'same already qualified ELF')
    need(g['native_calls']==g['native_calls_returned']==82 and g['synthetic_rows']==9234,'prior qualification scope')
    need(g['capacity_bits']==2176 and g['limbs']==34 and g['native_max_buffer_bytes']==262144,'same integer ABI')
    need(g['assembly_calls']==g['emission_calls']==g['compile_wrapper_calls']==1,'original one compilation')
    prior=read.json('PRIOR_NATIVE_RESULT.json');oldp=read.json('PRIOR_NATIVE_PROTOCOL.json')
    frozen=read.json('PRIOR_NATIVE_INPUTS.json');worlds=read.json('PRIOR_NATIVE_WORLD_RESULTS.json')
    need(prior['passed'] is True and prior['states_completed']==71433 and prior['worlds_completed']==161,'complete old-dot qualification')
    need(prior['counts']['old_gamma100_violations']==prior['counts']['new_gamma100_violations']==0,'old actual dot error qualified')
    need(prior['error_bound_exact']['gamma100_numerator']=='100' and prior['error_bound_exact']['gamma100_denominator']=='9007199254740892','same gamma100')
    need(prior['kernel_pins']==oldp['kernels']==frozen['kernels'],'original head/argmax certificate identity')
    need(prior['protocol_sha256']==frozen['protocol_sha256']==sha(read.local('PRIOR_NATIVE_PROTOCOL.json')),'old protocol linkage')
    need(prior['input_freeze']['sha256']==sha(read.local('PRIOR_NATIVE_INPUTS.json')) and prior['world_results']['sha256']==sha(read.local('PRIOR_NATIVE_WORLD_RESULTS.json')),'old frozen inputs/worlds linkage')
    screen=read.json('SCREEN_RESULT.json');screenp=read.json('SCREEN_PROTOCOL.json');sb=read.json('SCREEN_INPUT_BINDINGS.json')
    sm=manifest(read.local('SCREEN_OUTPUT_MANIFEST.json'))
    need(screen['status']=='COMPLETE_SAVED_ONLY_SCREEN' and screen['candidate_native_has_run'] is False,'completed original exact mask screen')
    need(screen['protocol_sha256']==sha(read.local('SCREEN_PROTOCOL.json')),'original screen protocol')
    need(screen['counts']['states']==71433 and screen['counts']['worlds']==161,'original full screen scope')
    for name in ('RESULT.json','INPUT_BINDINGS.json'):
        raw=read.local('SCREEN_'+name)
        need((len(raw),sha(raw))==(sm[name]['bytes'],sm[name]['sha256']),'screen output manifest '+name)
    need(sb['native_qualification_result_sha256']==sha(read.local('PRIOR_NATIVE_RESULT.json')) and sb['native_inputs_sha256']==prior['input_freeze']['sha256'] and sb['native_world_results_sha256']==prior['world_results']['sha256'],'screen same old-dot parent')
    need(sb['candidate_actual_original_Actor_fixed_H_terminal_qualifications'] is True and sb['full_H_raw_hashes_checked']==161,'prior fixed-H/terminal evidence')
    need(frozen['body_words_equal'] is True and frozen['minimum_nonzero_H_raw_dyadic_power']>=-873,'prior H source/grid certificate')
    master_raw=read.absolute(screenp['original_master']);pins=manifest(master_raw)
    need(sha(master_raw)==frozen['input_manifest_sha256']==sb['original_master_sha256'],'original complete master')
    for pin in frozen['source_read_ledger']:need(pins[pin['path']]==pin,'original source read ledger')
    data_root=Path(screenp['original_data_root']);cache=Path(screenp['native_private_root'])
    parent_raw=read.relative(data_root,pins['output/candidate_04/CANDIDATE_FROZEN.safetensors'])
    need(sha(parent_raw)==frozen['BP4_sha256']==screenp['BP4_sha256']==p['BP4_sha256'],'complete BP4 checkpoint')
    parent=checkpoint(parent_raw)
    index_raw=read.relative(data_root,pins['SANITIZED_WORLD_INDEX.json']);index=parse(index_raw)
    need(sha(index_raw)==frozen['index_sha256']==sb['index_sha256'],'exact original world/global order')
    need(index['world_count']==len(index['worlds'])==len(frozen['cases'])==len(worlds)==161 and index['states']==71433,'complete corpus')
    arms={}
    for name in ('direct','autograd2048'):
        expected=p['arms'][name];ap=screenp['arms'][name];sr=screen['arms'][name]
        need(ap['candidate_sha256']==sr['candidate_sha256']==expected['candidate_sha256'],'fixed endpoint full SHA')
        need(ap['original_planning_gate'] is sr['original_planning_gate'] is expected['original_planning_gate'],'original planning result preserved')
        mask=read.relative(read.root,sr['stable_mask'],71433)
        need(sr['stable_mask']==sm[sr['stable_mask']['path']] and sr['stable_mask']['sha256']==expected['stable_mask_sha256'],'exact expected mask identity')
        need(len(mask)==71433 and all(v in (0,1) for v in mask) and sum(mask)==sr['stable_states']==expected['stable_states'],'complete expected uint8 mask')
        candidate_raw=read.absolute(ap['checkpoint']);candidate=checkpoint(candidate_raw)
        need(sha(candidate_raw)==expected['candidate_sha256'],'complete candidate checkpoint')
        need(candidate['w1']==parent['w1'] and candidate['b1']==parent['b1'] and candidate['w2'][144:]==parent['w2'][144:] and candidate['b2'][3]==parent['b2'][3],'only Q147 editable; full body and B fixed')
        arms[name]={'checkpoint':candidate_raw,'weights':candidate['Q147'],'expected_mask':mask,'batches':[]}
    return {'prior':prior,'frozen':frozen,'worlds':worlds,'screen':screen,'screenp':screenp,'bindings':sb,'master_sha256':sha(master_raw),
            'pins':pins,'cache':cache,'parent_checkpoint':parent_raw,'parent_weights':parent['Q147'],'index_raw':index_raw,'index':index,'arms':arms}


def collect_rows(context,read,counts):
    import hashlib
    rows=bytearray();actions=bytearray();masks=bytearray();records=[]
    for item,case,qualified in zip(context['index']['worlds'],context['frozen']['cases'],context['worlds']):
        key=item['key'];n=item['states'];offset=item['offset']
        need(key==case['world']==qualified['world'] and n==case['states']==qualified['states'] and offset==case['offset']==qualified['offset']==len(actions),'whole original index/world/order')
        need(1<=n<=2048 and qualified['passed'] is True and qualified['old_gamma100_violations']==qualified['new_gamma100_violations']==0,'per-world old-dot qualification')
        for field,rel in [('replay_npz_sha256','output/candidate_04/replay/'+key+'.npz'),('migration_npz_sha256','output/migration/'+key+'.npz'),('world_gzip_sha256','inputs/worlds/'+key+'/WORLD.private.json.gz')]:
            need(case[field]==context['pins'][rel]['sha256'],'original source identity '+field)
        raw=read.relative(context['cache'],case['old_argmax_wire'],1<<20)
        expected=read.relative(context['cache'],case['expected_actions'],2048)
        need(len(raw)==48+56*n and len(expected)==n,'original saved byte extents')
        need(struct.unpack_from('<6Q',raw)==(int.from_bytes(b'HFARGM01','little'),1,n,6,56,0),'qualified source wire header')
        q_digest=hashlib.sha256()
        for local in range(n):
            start=48+56*local;mask=struct.unpack_from('<Q',raw,start)[0]
            need(1<=mask<=63 and expected[local]<6 and mask&(1<<expected[local]),'saved legal mask/action domains')
            q_digest.update(raw[start+8:start+56]);masks.append(mask)
        need(q_digest.hexdigest()==case['q_raw_sha256'] and sha(expected)==case['actions_raw_sha256'],'original q/action raw hashes')
        rows.extend(raw[48:]);actions.extend(expected)
        counts['saved_worlds_read']+=1;counts['saved_score_rows_read']+=n
        records.append({'world':key,'offset':offset,'states':n,'source_wire':case['old_argmax_wire'],
                        'q_raw_sha256':case['q_raw_sha256'],'actions_raw_sha256':case['actions_raw_sha256'],
                        'prior_hidden_raw_sha256':case['target_hidden49_raw_sha256'],'old_dot_qualification_reused':True})
    need(len(actions)==71433 and len(rows)==56*71433,'complete saved row order')
    need(sha(actions)==context['frozen']['BP4_policy_sha256']==context['bindings']['BP4_policy_sha256'],'complete BP4 actions')
    need(sha(masks)==context['bindings']['mask_bytes_sha256'],'complete original mask order')
    return bytes(rows),bytes(actions),records
