from evaluate import *
import unittest,itertools
class Planner(unittest.TestCase):
    def test_replay(self):
        data=run()
        assert json.loads(json.dumps(data))==json.loads((ROOT/'outcomes.json').read_bytes())
        assert data['rows']['gpt']==data['rows']['typed']
        for k in ['passed','after_gate','new_pass_among_pass','new_pass_among_failed']:
            assert data['rows']['menu'][k]==data['rows']['gpt'][k]
        assert data['upper']['passed']==6 and data['upper']['wrote']==12
        assert data['rows']['menu']['words']==136<262==data['rows']['gpt']['words']
        assert data['upper']['minimum_words_for_all_passes']==131
    def test_backing(self):
        p,m=materialize()
        assert p['typed']==p['gpt'] and p['menu']!=p['gpt']
        for i,row in enumerate(m):
            for k in range(4):
                s=row[k]
                assert s['op']==OPS[k] and s['before']==row[0]['before']
                if s['admitted']:
                    assert s['restored'] and s['after']['wrong']==s['after']['flips']==0
                    for a,b in zip(s['before']['laws'],s['after']['laws']):
                        assert b['J']>a['J'] and b['submit']==1
    def test_count(self):
        p,m=materialize();m=m[:6]
        for cnt in (None,(1,2,1,2)):
            naive=Counter()
            for z in itertools.product(range(4),repeat=len(m)):
                if cnt and any(cnt[j]!=z.count(j) for j in range(4)):continue
                naive[sum(int(v[k]['admitted']) for k,v in zip(z,m))]+=1
            assert dict(naive)==null(m,cnt)['accepted']
if __name__=='__main__':unittest.main()
