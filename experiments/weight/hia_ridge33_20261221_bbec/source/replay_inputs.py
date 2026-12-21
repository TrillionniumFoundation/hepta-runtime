"""Only hash-bound training statistics; no dataset or test reads."""
import io,json,re
from pathlib import Path
import numpy as np
from safetensors.numpy import load_file
from native_harness import need,sha
SEEDS=(20261221,20261222,20261223)
PARAMETERS={'fc1.weight':(32,24),'fc1.bias':(32,),'fc2.weight':(7,32),'fc2.bias':(7,)}

def parse_statistics(blob):
    with np.load(io.BytesIO(blob),allow_pickle=False) as a:
        need(set(a.files)=={'m','ce_g','brier_g'},'Statistics names')
        arrays={k:a[k] for k in a.files}
    for k,v in arrays.items():
        need(v.shape==((33,33) if k=='m' else (33,7)) and v.dtype==np.float64 and np.isfinite(v).all(),'Finite F64 statistics shape')
    need(np.array_equal(arrays['m'],arrays['m'].T),'Symmetric matrix')
    return arrays

def official_tensors(path,expected_sha):
    need(sha(path.read_bytes())==expected_sha,'Model SHA')
    arrays=load_file(str(path));need(set(arrays)==set(PARAMETERS),'Model names')
    for k,s in PARAMETERS.items():need(arrays[k].shape==s and arrays[k].dtype==np.float32 and np.isfinite(arrays[k]).all(),'Finite F32 model shape')
    need(sha(path.read_bytes())==expected_sha,'Model unchanged during read')
    return arrays

def head(arrays):
    a=np.empty((33,7),np.float64);a[:32]=arrays['fc2.weight'].T;a[32]=arrays['fc2.bias'];return a

def load_replay(run,protocol):
    run=Path(run).resolve();marker=run/'FROZEN.json'
    need(marker.is_file(),'Global FROZEN required')
    raw=marker.read_bytes();need(sha(raw)==protocol['frozen_sha256'],'Externally supplied global freeze SHA')
    frozen=json.loads(raw);signature=frozen['signature']
    need(frozen['schema']=='hepta.tiny7.independent-replay.frozen.v1' and
         frozen['all_three_seeds_and_45_candidates_frozen_before_test'] is True and
         frozen['test_scored_in_this_replay'] is False and frozen['original_source_restored'] is False,'Replay provenance')
    need(signature['replay_source_sha256']==protocol['replay_source_sha256'] and
         signature['protocol_sha256']==protocol['original_protocol_sha256'] and signature['data_sha256']==protocol['data_sha256'],'Input identity')
    need([x['seed'] for x in frozen['seeds']]==list(SEEDS),'Three seeds')
    receipts={x['path']:x for x in frozen['shared_files']};need(len(receipts)==len(frozen['shared_files']),'Duplicate receipt')
    opened={}
    def read(relative):
        need(relative in receipts,'Missing global receipt: '+relative)
        item=receipts[relative];path=(run/relative).resolve()
        need(path.is_relative_to(run) and not Path(relative).is_absolute() and path.is_file(),'Path escape/missing')
        blob=path.read_bytes();need(len(blob)==item['bytes'] and sha(blob)==item['sha256'],'Dependency SHA: '+relative)
        opened[relative]=item;return blob,path,item
    source,_,_=read('SOURCE/study_replay.py');original,_,_=read('SOURCE/PROTOCOL.json')
    need(sha(source)==protocol['replay_source_sha256'] and sha(original)==protocol['original_protocol_sha256'],'Source bytes')
    p=json.loads(original)['residual_edit']
    need(p['lambda']==protocol['lambda'] and p['ce_eta']==protocol['etas']['ce'] and p['brier_eta']==protocol['etas']['brier'],'Frozen lambda/eta')
    problems=[]
    for entry in frozen['seeds']:
        prefix=entry['path'];parts=Path(prefix).parts
        need(len(parts)==3 and parts[:2]==('seeds',str(entry['seed'])) and re.fullmatch(r'attempt_[0-9]{3,}',parts[2]),'Seed path')
        sr,_,_=read(prefix+'/SEED_FROZEN.json');need(sha(sr)==entry['seed_manifest_sha256'],'Seed manifest SHA')
        seed=json.loads(sr);need(seed['seed']==entry['seed'] and seed['signature']==signature and seed['test_scored'] is False,'Seed provenance')
        candidates={x['arm']:x for x in seed['candidates']};need(len(candidates)==len(seed['candidates'])==15,'Candidate count')
        sf={x['path']:x for x in seed['files']};need(len(sf)==len(seed['files']),'Duplicate seed receipt')
        def dependency(name):
            need(name in sf,'Missing seed receipt')
            blob,path,item=read(prefix+'/'+name)
            need(item['bytes']==sf[name]['bytes'] and item['sha256']==sf[name]['sha256'],'Seed/global receipt mismatch')
            return blob,path,item
        blob,_,stats_receipt=dependency('SHARED_STATISTICS.npz')
        need(stats_receipt['sha256']==protocol['statistics_sha256'][str(entry['seed'])],'Predeclared real statistics SHA')
        stats=parse_statistics(blob)
        blob,_,_=dependency('SHARED_DETAILS.json');details=json.loads(blob)
        need(details['ridge']==protocol['lambda'] and details['features']==33 and details['n']==55652 and details['bias_penalized'] is True,'Statistics contract')
        _,path,base_receipt=dependency('baseline.safetensors');baseline=official_tensors(path,base_receipt['sha256'])
        for target in ('ce','brier'):
            arm=target+'_ridge';_,path,model_receipt=dependency('arms/'+arm+'/model.safetensors')
            need(model_receipt['sha256']==candidates[arm]['model_sha256'],'Frozen candidate identity')
            model=official_tensors(path,model_receipt['sha256'])
            blob,_,diag_receipt=dependency('arms/'+arm+'/DIAGNOSTICS.json');objective=json.loads(blob)['same_j']
            need(objective['lambda']==protocol['lambda'] and objective['eta']==protocol['etas'][target] and objective['fixed_baseline_residual'] is True,'Fixed objective')
            problems.append({'seed':entry['seed'],'target':target,'m':stats['m'],'g':stats[target+'_g'],
                'eta':protocol['etas'][target],'baseline':baseline,'frozen_candidate':model,'objective':objective,
                'input_receipts':{'statistics':stats_receipt,'baseline':base_receipt,'candidate':model_receipt,'diagnostics':diag_receipt}})
    need(len(problems)==6,'Exactly six prescribed solves')
    return problems,{'frozen_sha256':protocol['frozen_sha256'],'signature':signature,'dependency_receipts':list(opened.values()),
        'test_files_opened':False,'dataset_opened':False,'historical_lost_six_inputs_recovered':False,
        'source_kind':'new independent replay; no claim of recovering the lost original statistics'}
