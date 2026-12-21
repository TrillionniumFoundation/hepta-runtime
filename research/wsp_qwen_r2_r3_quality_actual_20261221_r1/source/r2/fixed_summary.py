"""Prespecified fixed-eight denominators; exact missing-outcome bounds."""
from fractions import Fraction
from math import comb
ARMS=('base','published_edit','layer15_only','layer19_only')
INDICES=(956,673,1242,721,1177,235,457,635)
PAIRS=(('published_edit','base'),('layer15_only','base'),('layer19_only','base'))
def need(v,m):
    if not v: raise ValueError(m)
def exact(v):
    v=Fraction(v)
    return {'numerator':v.numerator,'denominator':v.denominator,'display':float(v)}
def bounds(values,coefficients):
    lo=hi=0
    for v,c in zip(values,coefficients):
        need(v is None or type(v) is bool,'BINARY_OR_UNKNOWN')
        if v is None: lo+=min(c,0);hi+=max(c,0)
        else:lo+=c*int(v);hi+=c*int(v)
    return lo,hi
def summarize(rows,cells):
    need(len(cells)==8 and [(r['arm'],r['question_index']) for r in rows]==
         [(a,i) for a in ARMS for i in INDICES],'ALL_32_ORDERED_SLOTS')
    by={(r['arm'],r['question_index']):r for r in rows}
    def y(a,i):
        r=by[a,i]
        if r['status']!='GRADED':return None
        need(type(r['correct']) is bool and (r['lenient_correct'] is None or type(r['lenient_correct']) is bool),'PRIMARY_BOOLEAN_SECONDARY_BOOLEAN_OR_UNKNOWN')
        return r['correct']
    arms=[]
    for a in ARMS:
        rs=[by[a,i] for i in INDICES];gs=[r for r in rs if r['status']=='GRADED']
        c=sum(r['correct'] for r in gs);u=8-len(gs);counts={}
        for r in rs:counts[r['status']]=counts.get(r['status'],0)+1
        arms.append({'arm':a,'planned':8,'planned_cells':2,'observed_formal_terminal_cells':sum('provider_terminal_state' in c for c in cells if c['active_cell']['arm']==a),'verified_complete_original_answers':sum(
            r['original_complete_response_verified'] for r in rs),'graded':len(gs),
            'known_correct':c,'known_wrong':len(gs)-c,'quality_unknown':u,'unscored_slots_from_observed_noncomplete_cells':sum(r['status']!='GRADED' and r.get('provider_terminal_state') is not None and not r['whole_cell_science_complete'] for r in rs),'unscored_slots_without_verified_terminal':sum(r['status']!='GRADED' and r.get('provider_terminal_state') is None for r in rs),
            'accuracy_identification_interval_n8':[exact(Fraction(c,8)),exact(Fraction(c+u,8))],
            'completed_answer_accuracy_secondary':exact(Fraction(c,len(gs))) if gs else None,
            'secondary_denominator':len(gs),'lenient_known_secondary':sum(r['lenient_correct'] is not None for r in gs),'lenient_correct_secondary':sum(r['lenient_correct'] is True for r in gs),
            'token_cap_complete_answers':sum(r.get('finish_reason')=='length' for r in gs),
            'complete_answers_from_noncomplete_cells':sum(r['original_complete_response_verified'] and
                not r['whole_cell_science_complete'] for r in rs),'slot_status_counts':counts})
    pairs=[]
    for a,b in PAIRS:
        individual=[];wins=losses=ties=unknown=low=high=0
        for i in INDICES:
            ya,yb=y(a,i),y(b,i);lo,hi=bounds((ya,yb),(1,-1));low+=lo;high+=hi
            if ya is None or yb is None:status='UNKNOWN_PAIR';unknown+=1
            elif ya>yb:status='EDITED_WIN';wins+=1
            elif ya<yb:status='EDITED_LOSS';losses+=1
            else:status='TIE';ties+=1
            individual.append({'question_index':i,'edited':ya,'base':yb,'status':status,'interval':[lo,hi]})
        pairs.append({'edited':a,'base':b,'planned':8,'wins':wins,'losses':losses,'ties':ties,
            'unknown':unknown,'per_question':individual,
            'mean_difference_interval_n8':[exact(Fraction(low,8)),exact(Fraction(high,8))]})
    interaction=[];low=high=0
    for i in INDICES:
        values=[y(a,i) for a in ('published_edit','layer15_only','layer19_only','base')]
        lo,hi=bounds(values,(1,-1,-1,1));low+=lo;high+=hi
        interaction.append({'question_index':i,'terms':values,'interval':[lo,hi],
                            'fully_observed':all(v is not None for v in values)})
    statistics={'status':'NOT_COMPUTED_INCOMPLETE_FIXED_FAMILY','family_size':3,
        'method':'two-sided exact discordant-pair binomial, Holm correction',
        'assumption':'Conditional sign exchangeability of discordant paired outcomes; this is not established by common batch seeds or eight questions.',
        'results':[]}
    if all(p['unknown']==0 for p in pairs):
        ps=[]
        for p in pairs:
            n=p['wins']+p['losses']
            ps.append(Fraction(1) if n==0 else min(Fraction(1),Fraction(
                2*sum(comb(n,k) for k in range(min(p['wins'],p['losses'])+1)),2**n)))
        adjusted={};running=Fraction(0)
        for rank,j in enumerate(sorted(range(3),key=lambda j:(ps[j],j))):
            running=max(running,min(Fraction(1),(3-rank)*ps[j]));adjusted[j]=running
        statistics.update(status='COMPUTED_COMPLETE_FIXED_FAMILY',results=[
            {'edited':p['edited'],'base':p['base'],'discordant':p['wins']+p['losses'],
             'raw_p':exact(ps[j]),'holm_p':exact(adjusted[j])} for j,p in enumerate(pairs)])
    return {'schema':'hepta.qwen.r2.fixed-analysis.v1','planned_cells':8,'planned_questions':8,
        'planned_answers':32,'cells':cells,'arms':arms,'three_base_contrasts':pairs,
        'correctness_interaction':{'formula':'both-layer15-layer19+base','per_question':interaction,
            'mean_interval_n8':[exact(Fraction(low,8)),exact(Fraction(high,8))],'descriptive_only':True},
        'small_sample_statistics':statistics,'missing_imputed_as_success_or_wrong':False,
        'restoration_not_a_quality_filter':True,'new_model_or_decode_calls':0,
        'full_author_accuracy_reproduction':False}
