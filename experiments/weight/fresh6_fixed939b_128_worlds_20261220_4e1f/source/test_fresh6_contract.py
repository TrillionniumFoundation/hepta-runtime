"""Preparation qualifications: saved bytes and artificial data only; no science."""
from pathlib import Path
from fractions import Fraction as F
from types import SimpleNamespace
import copy,gzip,json,unittest
from fivearm_contract import ARMS,baselines,verify_model_family,verify_admission,verify_world_metadata,aggregate,primary_sign_tests
from fresh16_sampling import sample
from fresh16_support import ROOT

def artificial_worlds(npos=0,nneg=0,constant=0):
    result=[]
    for g in range(128):
        i=g%64;delta=F(1 if i<npos else -1 if i<npos+nneg else constant)
        laws={}
        for law in ('learned','independent'):
            roots={a:(delta if a=='candidate_939b' else F(0)) for a in ARMS}
            laws[law]={}
            for a in ARMS:
                contrasts={}
                for b in baselines(a):
                    d=roots[a]-roots[b];contrasts[b]={'states':1,'negative':int(d<0),'equal':int(d==0),'positive':int(d>0),'minimum':d,'maximum':d,'sum':d,'mean':d}
                laws[law][a]={'root':roots[a],'versus':contrasts}
        result.append({'split':'iid' if g<64 else 'ood','index':i,'global_index':g,'laws':laws,'action_changes':{a:{b:0 for b in baselines(a)} for a in ARMS}})
    return result
def fraction(x):return F(int(x['numerator_hex'],16),int(x['denominator_hex'],16))

class Contracts(unittest.TestCase):
    def test_saved_five_model_family_and_admission(self):
        models={a:json.loads(gzip.decompress((ROOT/'inputs/models'/f'{a}.json.gz').read_bytes())) for a in ARMS}
        report=verify_model_family(models);self.assertEqual(report['candidate_939b']['Q_words_changed_from_R3'],147)
        decision=json.loads((ROOT/'preparation/FIVE_ARM_ROSTER.private.json').read_bytes())
        pins={a:{'sha256':decision['model_sha256'][a]} for a in ARMS}
        self.assertTrue(verify_admission(decision,pins)['same_939b_validation_accepted'])
        pins['candidate_939b']['sha256']='0'*64
        with self.assertRaises(ValueError):verify_admission(decision,pins)

    def test_non_q_edit_rejected(self):
        models={a:json.loads(gzip.decompress((ROOT/'inputs/models'/f'{a}.json.gz').read_bytes())) for a in ARMS}
        models['candidate_939b']['network']['b2'][3]+=1
        with self.assertRaises(ValueError):verify_model_family(models)

    def test_domain_local_metadata(self):
        rows=[{'split':'iid' if g<64 else 'ood','index':g%64,'global_index':g,'slot':g%64+7,'public':{'id':'ns/'+('iid' if g<64 else 'ood')+'/'+str(g%64+7)}} for g in range(128)]
        self.assertEqual(verify_world_metadata(rows,'ns')['worlds'],128)
        rows[64]['index']=64
        with self.assertRaises(ValueError):verify_world_metadata(rows,'ns')

    def test_aggregate_denominator_is_64(self):
        r=aggregate(artificial_worlds(5,2),ARMS)
        for split in ('iid','ood'):
            for law in ('learned','independent'):
                x=r[split][law]['candidate_939b']['versus']['f32_576']
                self.assertEqual(fraction(x['mean_root_delta']),F(3,64));self.assertEqual(x['positive_worlds'],5);self.assertEqual(x['negative_worlds'],2)

    def test_zero_sign_results(self):
        r=primary_sign_tests(artificial_worlds())
        self.assertEqual(r['family_size'],4)
        for x in r['endpoints']:
            self.assertEqual(fraction(x['two_sided_exact_p']),1);self.assertEqual(x['zero'],64);self.assertFalse(x['reject_sign_null_at_0_05'])

    def test_five_same_sign_not_holm_significant(self):
        for x in primary_sign_tests(artificial_worlds(5))['endpoints']:
            self.assertEqual(fraction(x['two_sided_exact_p']),F(1,16));self.assertEqual(fraction(x['Holm_adjusted_p']),F(1,4));self.assertFalse(x['reject_sign_null_at_0_05'])

    def test_complete_positive_and_negative_sign_symmetry(self):
        a=primary_sign_tests(artificial_worlds(64));b=primary_sign_tests(artificial_worlds(0,64))
        for x,y in zip(a['endpoints'],b['endpoints']):
            self.assertEqual(fraction(x['two_sided_exact_p']),F(1,2**63));self.assertEqual(x['two_sided_exact_p'],y['two_sided_exact_p']);self.assertTrue(x['reject_sign_null_at_0_05'])

    def test_holm_unequal_endpoint_order(self):
        worlds=artificial_worlds(64)
        for w in worlds:
            if w['split']=='ood':w['laws']['independent']['candidate_939b']['root']=F(0)
        r=primary_sign_tests(worlds)['endpoints'];self.assertEqual(fraction(r[-1]['Holm_adjusted_p']),1)
        self.assertEqual(sum(x['reject_sign_null_at_0_05'] for x in r),3)

    def test_sampling_history_only_and_peer_duplicates(self):
        class PCG:pass
        class Rng:
            def __init__(self):self.bit_generator=PCG()
            def choice(self,*a,**k):return 0
        np=SimpleNamespace(random=SimpleNamespace(PCG64=PCG,default_rng=lambda seed:Rng()))
        ctx=SimpleNamespace(protocol={'prior_distances':[0],'train_domain':{},'ood_domain':{}})
        known=frozenset('known'+str(i) for i in range(4112));records=[]
        count={k:0 for k in ('default_rng_calls','rng_choice_calls','proposal_calls_started','proposal_calls_completed')}
        def draw(d,ctx,domain,rng,split,slot):
            for _ in range(6):rng.choice([0])
            return {'signature':'known0' if slot==0 else 'same_peer','id':d['namespace']+'/'+split+'/'+str(slot)}
        rows,receipt=sample(np,ctx,bytes(131072),known,draw,lambda x:x['signature'],records.append,SimpleNamespace(check=lambda:None),'synthetic',count)
        self.assertEqual(len(rows),128);self.assertEqual(receipt['retained_peer_duplicates'],127)
        self.assertEqual(count['default_rng_calls'],130);self.assertEqual(count['rng_choice_calls'],780)
        self.assertEqual([r['domains'][s]['historical_rejections'] for r in [receipt] for s in ('iid','ood')],[1,1])

    def test_wrong_ledger_fails_before_fake_rng(self):
        with self.assertRaises(ValueError):sample(None,None,bytes(131072),frozenset(),None,None,None,None,None,{})

if __name__=='__main__':unittest.main(verbosity=2)
