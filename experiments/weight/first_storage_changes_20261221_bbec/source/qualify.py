"""Frozen finite synthetic cases only. Never opens real models, H or guards."""
import sys,time
sys.dont_write_bytecode=True
ENTRY_WALL=time.monotonic()
from common import *
from path_search import *
from ieee_reference import ReferencePath,round_word,exact_word
from assets_and_guard import with_Q,stored_Q,same_non_Q,save_reload_model
import tempfile

ROOT=Path(__file__).resolve().parents[1]

def main():
    raw=(ROOT/'QUALIFICATION_FROZEN.json').read_bytes();freeze=decode(raw)
    for item in freeze['source_files']:checked(ROOT,item)
    cases=decode(checked(ROOT,freeze['cases']))
    counters=Counter();groups=[]
    def record(name,details):groups.append({'name':name,'passed':True,'details':details})
    def no_budget(*unused):pass
    for width in (32,64):
        for word in cases['roundtrip_words'][str(width)]:
            value=exact_word(word,width,counters)
            need(round_word(value,width,counters,word>>(width-1))==word,'exact IEEE roundtrip')
    record('finite_normal_subnormal_signed_zero_extremes',cases['roundtrip_words'])
    for row in cases['exact_rounding']:
        need(round_word(F(row['value']),row['width'],counters,row.get('zero_sign',0))==row['expected_word'],
             'specified nearest-even rational result')
    record('independent_known_even_odd_ties_and_underflow',{'cases':len(cases['exact_rounding'])})
    for row in cases['path_cases']:
        count=Counter();p=PrimaryPath(row['e32'],row['c32'],count,no_budget)
        ref=ReferencePath(row['e32'],row['c32'],count,no_budget)
        need(tuple(ref.d64)==p.d64,'independent exact subtraction RN64 including signs')
        for alpha in row['alpha_words']:
            need(p.query(alpha)==ref.full(alpha),'primary vs independent staged RN64/RN32')
        if 'expected' in row:
            need([list(p.query(a)) for a in row['alpha_words']]==row['expected'],'explicit path outputs')
        counters.update(count)
    record('split_float_vs_exact_reference_including_zero_direction',{'cases':len(cases['path_cases'])})
    row=cases['double_rounding'];count=Counter()
    p=PrimaryPath(row['e32'],row['c32'],count,no_budget);ref=ReferencePath(row['e32'],row['c32'],count,no_budget)
    alpha=row['alpha_word'];actual=p.query(alpha)
    direct=round_word(exact_word(row['e32'][0],32,count)+exact_word(alpha,64,count)*
                      (exact_word(row['c32'][0],32,count)-exact_word(row['e32'][0],32,count)),32,count)
    need(actual==ref.full(alpha)==tuple(row['expected_staged']) and direct==row['expected_direct'],
         'double rounding differs from a single exact RN32')
    counters.update(count);record('actual_double_rounding_is_not_single_RN32',row)
    for row in cases['search_cases']:
        count=Counter();p=PrimaryPath(row['e32'],row['c32'],count,no_budget)
        ref=ReferencePath(row['e32'],row['c32'],count,no_budget)
        results=find_two(p,ref,row['upper_alpha_word'])
        events=[r['event'] for r in results if r['event'] is not None]
        need([x['alpha_word'] for x in events]==row['expected_event_words'],'known earliest first and second changes')
        need(len(results)<=2 and count['primary_path_queries']<=130 and
             count['reference_endpoint_queries']<=4,'per-ray primary/reference caps')
        for expected in row.get('local_windows',[]):
            center=expected['center_word'];values=[]
            for word in range(center-4,center+5):values.append(p.query(word))
            need(all(v==tuple(expected['before']) for v in values[:4]),'four predecessor words independent finite window')
            need(all(v==tuple(expected['after']) for v in values[4:]),'event and four successor words independent finite window')
        if row.get('exhaustive_through_upper'):
            values=[p.query(a) for a in range(row['upper_alpha_word']+1)]
            changes=[a for a in range(1,len(values)) if values[a]!=values[a-1]]
            need(changes==row['expected_event_words'],'small finite full enumeration')
        counters.update(count)
    record('first_two_events_and_bounded_independent_word_windows',{'cases':len(cases['search_cases'])})
    row=cases['suffix_counterexample'];count=Counter()
    p=PrimaryPath(row['e32'],row['c32'],count,no_budget)
    observed=[p.query(a)==tuple(row['reference']) for a in row['alpha_words']]
    need(observed==[False,True,False],'equality not monotone on full interval for intermediate reference')
    counters.update(count);record('suffix_only_monotonicity_boundary',{'observed':observed})
    for text in cases['floor_bounds']:
        bound=F(text);w=floor_alpha(bound,counters)
        need(exact_word(w,64,counters)<=bound and
             (w==ONE64 or exact_word(w+1,64,counters)>bound),'exact floor independently bracketed')
    record('correct_rational_U_outer_to_binary64_floor',{'cases':len(cases['floor_bounds'])})
    toy={'network':{'w2':[[0.0]*48 for _ in range(4)],'b2':[0.0]*4},
         'fixed_fixture':{'name':'synthetic_not_checkpoint','signed_zero':-0.0}}
    toy['network']['w2'][3][0]=-0.0;toy['network']['b2'][3]=0.25
    words=[0]*147;words[0]=0x80000000;words[109]=1;words[146]=0xbf800000
    model=with_Q(toy,words);same_non_Q(model,toy)
    with tempfile.TemporaryDirectory(prefix='firstchanges_synthetic_') as tmp:
        reread,item=save_reload_model(Path(tmp)/'TOY.json.gz',model,toy,words,counters)
        need(stored_Q(reread)==tuple(words),'F32 readback including signed zero and subnormal')
    record('synthetic_full_model_non_Q_and_F32_storage_roundtrip',{'changed_coordinates':[0,109,146]})
    for item in freeze['source_files']:checked(ROOT,item)
    result={'schema':'hepta.first-storage-changes.synthetic-qualification.v1','all_passed':True,
            'groups':groups,'qualification_freeze':pin(raw),'source_files':freeze['source_files'],
            'runtime_profile':profile(),'counts':dict(counters),'actual_model_reads':0,
            'actual_guard_checks':0,'actual_alpha_path_queries':0,'actual_new_event_vectors':0,
            'Actor':0,'head':0,'fit':0,'DP':0,'synthetic_only':True,
            'process_CPU_seconds':time.process_time(),'wall_since_module_entry_seconds':time.monotonic()-ENTRY_WALL}
    save(ROOT/'SYNTHETIC_QUALIFICATION_v1.json',result)
    print(json.dumps({'all_passed':True,'groups':len(groups),'actual_alpha_path_queries':0}))

if __name__=='__main__':main()
