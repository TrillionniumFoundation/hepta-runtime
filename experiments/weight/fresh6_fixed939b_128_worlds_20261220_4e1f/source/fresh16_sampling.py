"""Saved tape, unchanged proposal AST, history-only rejection; no peer dedup."""
from fresh16_support import need
class CountedRng:
    def __init__(self, rng, count): self.rng,self.count=rng,count
    def choice(self,*args,**kwargs):
        self.count["rng_choice_calls"]+=1
        return self.rng.choice(*args,**kwargs)
def sample(np,ctx,tape,known,draw_one,signature,record,budget,namespace,count):
    need(type(tape)is bytes and len(tape)==131072,"one complete tape")
    need(type(known)is frozenset and len(known)==4112,"fixed full known4112 set")
    d={"namespace":namespace,"prior_distances":ctx.protocol["prior_distances"]}
    rows=[];receipt={}
    for domain_index,split in enumerate(("iid","ood")):
        domain=ctx.protocol["train_domain" if split=="iid" else "ood_domain"]
        accepted=rejected=proposed=0
        for slot in range(4096):
            budget.check(); offset=(domain_index*4096+slot)*16
            seed=int.from_bytes(tape[offset:offset+16],"big",signed=False)
            count["default_rng_calls"]+=1; rng=np.random.default_rng(seed)
            need(type(rng.bit_generator)is np.random.PCG64,"frozen actual PCG64")
            count["proposal_calls_started"]+=1; before=count["rng_choice_calls"]
            public=draw_one(d,ctx,domain,CountedRng(rng,count),split,slot)
            need(count["rng_choice_calls"]-before==6,"six original choices")
            count["proposal_calls_completed"]+=1; key=signature(public); old=key in known
            record({"split":split,"slot":slot,"accepted":not old,"historical_match":old,"signature":key,"public":public})
            proposed+=1
            if old: rejected+=1; continue
            rows.append({"split":split,"index":accepted,"global_index":len(rows),"slot":slot,"signature":key,"public":public});accepted+=1
            if accepted==64: break
        need(accepted==64,"fixed tape exhausted; no redraw")
        receipt[split]={"accepted":accepted,"proposed":proposed,"historical_rejections":rejected}
    need(len(rows)==128 and count["default_rng_calls"]<=8192 and count["rng_choice_calls"]<=49152,"sampling caps")
    return rows,{"domains":receipt,"retained_peer_duplicates":128-len({r["signature"] for r in rows}),"history_never_extended_during_sampling":True}
