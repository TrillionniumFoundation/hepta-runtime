"""Fixed non-FMA path; at most two earliest storage changes on each ray."""
import math,struct
from common import need,pin
from ieee_reference import exact_word,round_word

ONE64=0x3ff0000000000000

def f32(word):return struct.unpack('<f',struct.pack('<I',word))[0]
def f64(word):return struct.unpack('<d',struct.pack('<Q',word))[0]
def u64(value):return struct.unpack('<Q',struct.pack('<d',value))[0]
def u32(value):return struct.unpack('<I',struct.pack('<f',value))[0]
def packed(words):return struct.pack('<'+'I'*len(words),*words)

def floor_alpha(bound,count):
    need(0<=bound<=1,'inherited rational necessary bound in unit interval')
    # Independent integer rational RN64, then exact order check; no float(bound).
    w=round_word(bound,64,count)
    if exact_word(w,64,count)>bound:w-=1
    need(0<=w<=ONE64 and exact_word(w,64,count)<=bound,'lower alpha endpoint')
    need(w==ONE64 or exact_word(w+1,64,count)>bound,'largest admissible alpha word')
    count['upper_bound_floor_conversions']+=1
    return w

class PrimaryPath:
    def __init__(self,e32,c32,count,budget):
        need(len(e32)==len(c32) and 1<=len(e32)<=147,'primary dimensions')
        self.e32=tuple(e32);self.c32=tuple(c32);self.count=count;self.budget=budget
        self.e=[f32(w) for w in e32];c=[f32(w) for w in c32]
        need(all(math.isfinite(x) for x in self.e+c),'finite original F32 coordinates')
        self.count['primary_input_F32_to_F64_decodes']+=2*len(e32)
        self.d=[]
        for x,y in zip(self.e,c):
            self.d.append(y-x)
            count['primary_direction_F64_subtractions']+=1
        self.d64=tuple(map(u64,self.d))

    def coordinate(self,alpha,j):
        product=alpha*self.d[j]
        total=self.e[j]+product
        need(math.isfinite(product) and math.isfinite(total),'finite split F64 path')
        word=u32(total)
        need((word&0x7f800000)!=0x7f800000,'finite actual stored F32 result')
        self.count['primary_positive_alpha_coordinate_paths']+=1
        self.count['primary_F64_multiplications']+=1
        self.count['primary_F64_additions']+=1
        self.count['primary_F32_storage_conversions']+=1
        return word

    def query(self,alpha_word,reference=None):
        self.budget();need(0<=alpha_word<=ONE64,'declared positive alpha word or zero')
        self.count['primary_path_queries']+=1
        alpha=f64(alpha_word);self.count['primary_alpha_word_decodes']+=1
        out=[]
        for j in range(len(self.e32)):
            if alpha_word==0:
                word=self.e32[j];self.count['primary_alpha_zero_copied_words']+=1
            else:word=self.coordinate(alpha,j)
            self.count['primary_words_observed']+=1
            if reference is not None:
                self.count['primary_word_comparisons']+=1
                if word!=reference[j]:
                    return {'alpha_word':alpha_word,'matched':False,'coordinates_compared':j+1,
                            'first_difference':{'coordinate':j,'expected_u32':reference[j],'actual_u32':word}}
            out.append(word)
        if reference is not None:
            return {'alpha_word':alpha_word,'matched':True,'coordinates_compared':len(out),
                    'first_difference':None}
        return tuple(out)

def next_change(path,reference_path,k0,qref,upper,index):
    need(0<=k0<=upper<=ONE64,'suffix bounds')
    result={'event_index':index,'suffix_start_word':k0,'upper_alpha_word':upper,
            'reference_words_pin':pin(packed(qref)),'trace':[]}
    if k0==upper:
        result.update(status='SUFFIX_EXHAUSTED_AT_START',event=None);return result
    probe=path.query(upper,qref);result['trace'].append(probe)
    if probe['matched']:
        result.update(status='NO_FURTHER_DISTINCT_VECTOR_THROUGH_UPPER',event=None);return result
    low,high=k0,upper;midpoints=0
    while high-low>1:
        midpoint=(low+high)//2;probe=path.query(midpoint,qref)
        result['trace'].append(probe);midpoints+=1
        if probe['matched']:low=midpoint
        else:high=midpoint
    need(midpoints<=62,'fixed binary64 midpoint query cap')
    before=path.query(high-1,qref)
    need(before['matched'],'independent primary predecessor replay remains old vector')
    winner=path.query(high)
    need(winner!=qref,'independent primary endpoint replay changes storage')
    before_ref=reference_path.full(high-1);winner_ref=reference_path.full(high)
    need(before_ref==qref and winner_ref==winner,'independent exact staged-RNE predecessor and endpoint')
    changed=[j for j,(x,y) in enumerate(zip(qref,winner)) if x!=y]
    numeric=[j for j in changed if f32(qref[j])!=f32(winner[j])]
    event={'alpha_word':high,'alpha_hex':f64(high).hex(),
           'alpha_exact':str(exact_word(high,64,path.count)),
           'predecessor_alpha_word':high-1,'predecessor_primary_replay':before,
           'reference_Fraction_staged_RNE_both_pass':True,'words_u32':list(winner),
           'words_pin':pin(packed(winner)),'changed_from_previous':changed,
           'numerically_changed_from_previous':numeric,
           'only_signed_zero_changes_from_previous':not numeric,
           'changed_words':[{'coordinate':j,'old_u32':qref[j],'new_u32':winner[j]} for j in changed]}
    result.update(status='EARLIEST_DISTINCT_STORED_VECTOR_FOUND',midpoint_queries=midpoints,event=event)
    return result

def find_two(path,reference_path,upper):
    need(tuple(reference_path.d64)==path.d64,'independent rounded direction words agree')
    start=0;qref=path.e32;searches=[]
    for index in (1,2):
        result=next_change(path,reference_path,start,qref,upper,index);searches.append(result)
        if result['event'] is None:break
        start=result['event']['alpha_word'];qref=tuple(result['event']['words_u32'])
    return searches
