"""Immutable model bytes and unchanged original exact guard; no Actor imports."""
from common import *
from path_search import f32,u32,packed
import base64,copy,importlib

def head(model):
    n=model['network']
    need(len(n['w2'])==len(n['b2'])==4 and all(len(x)==48 for x in n['w2']),
         'original full4x48+bias head')
    return [finite_word(v) for row,bias in zip(n['w2'],n['b2']) for v in [*row,bias]]

def same_non_Q(model,reference):
    obj=copy.deepcopy(model)
    obj['network']['w2'][:3]=copy.deepcopy(reference['network']['w2'][:3])
    obj['network']['b2'][:3]=copy.deepcopy(reference['network']['b2'][:3])
    need(canonical(obj)==canonical(reference),'all literal non-Q fields and fixed B49 retained')

def stored_Q(model):
    values=head(model)[:147];words=[]
    for v in values:
        w=u32(v)
        need(struct.pack('<d',f32(w))==struct.pack('<d',v),'actual exact F32 storage including zero sign')
        words.append(w)
    return tuple(words)

def with_Q(model,words):
    need(len(words)==147,'complete Q147 endpoint')
    obj=copy.deepcopy(model)
    for a in range(3):
        row=[f32(x) for x in words[49*a:49*(a+1)]]
        obj['network']['w2'][a]=row[:48];obj['network']['b2'][a]=row[48]
    same_non_Q(obj,model);need(stored_Q(obj)==tuple(words),'model has exact proposed words')
    return obj

def save_reload_model(path,model,reference,words,count):
    item=save(path,model,True)
    raw=Path(path).read_bytes();count['endpoint_model_readback_bytes']+=len(raw)
    need(pin(raw)=={k:item[k] for k in ('bytes','sha256')},'complete saved model identity')
    reread=decode(raw,True);same_non_Q(reread,reference)
    need(stored_Q(reread)==tuple(words),'saved Q147 endpoint byte identity')
    need(struct.pack('<49d',*head(reread)[147:])==struct.pack('<49d',*head(reference)[147:]),
         'saved fixed B49 exact word identity')
    count['endpoint_full_model_save_reload_checks']+=1
    return reread,item

def load_models(raws,count):
    frozen=decode(raws['inputs/run_v1/CANDIDATES_FROZEN.json'])
    entries={x['relative_path']:x for x in frozen['files']};models={};words={}
    for arm in ('e6',)+ARMS:
        rel=('baselines/e6' if arm=='e6' else 'candidates/'+arm)+'/MODEL.json.gz'
        raw=raws['inputs/run_v1/'+rel]
        need(pin(raw)=={k:entries[rel][k] for k in ('bytes','sha256')},'original frozen checkpoint identity')
        models[arm]=decode(raw,True);words[arm]=stored_Q(models[arm])
        count['input_Q_F32_word_checks']+=147
        same_non_Q(models[arm],models.get('e6',models[arm]))
    return models,words

def load_compiled(root,raws,count,budget):
    import numpy as np
    sys.path.insert(0,str(Path(root)/'dependencies'))
    loader=importlib.import_module('load_shared_problem')
    checker=importlib.import_module('exact_shared_final')
    data={n:raws['inputs/original_guard/'+n] for n in loader.rational_codec.SHARED_NAMES}
    cp=raws['inputs/provenance/ADMITTED_COMMON_PROTOCOL.json']
    cr=raws['inputs/provenance/ADMITTED_COMMON_RESULT.json'];report=decode(cr)['common_report']
    expected={'dense_A_sha256':report['A']['sha256'],'dense_rhs_sha256':report['rhs']['sha256'],
              'identities_canonical_sha256':report['identities_sha256'],
              'fixed_components':{k:{a:report[k][a] for a in ('bytes','sha256')} for k in ('q0','lower','upper')}}
    fixed=data['SHARED_PARAMETERS.f64le']
    expected['components']={role:pin(data[name]) for role,name in loader.ROLES.items()}
    expected['fixed_components'].update(B49=pin(fixed[3528:3920]),parent196=pin(fixed[3920:5488]))
    spec={'admitted_common_protocol':{**pin(cp),'base64':base64.b64encode(cp).decode()},
          'admitted_common_result':{**pin(cr),'base64':base64.b64encode(cr).decode()},
          'shared_decoder_expected':expected}
    return loader.load_problem(np,data,spec,count,budget),checker

def guard(model,compiled,checker,shared_count,budget):
    import numpy as np
    same_non_Q(model,compiled['model'])
    count=Counter({k:shared_count[k] for k in ('saved_old_constant_predicates_checked',
                  'saved_new_constant_predicates_checked','saved_fixed_B_trust_predicates_checked')})
    theta=np.asarray(head(model),dtype='<f8')
    report=checker.check(compiled,theta,count,budget)
    half=compiled['halfside'];q=list(map(F,theta[:147]));center=compiled['parent_exact'][:147]
    failed=[j for j,(x,c) in enumerate(zip(q,center)) if not c-half<=x<=c+half]
    count['original_Fraction_outer_box_inequalities_checked']=294
    report.update(original_Fraction_outer_box_failed_coordinates=failed,outer_box_passed=not failed,
                  original_guard_pass=bool(report['passed'] and not failed),
                  legacy_center_is_not_E6=True,actual_Actor_NDU_value_and_OOS_qualified=False,
                  historical_source_no_further_search_flag_is_not_current_authorization=True)
    return report,dict(count)
