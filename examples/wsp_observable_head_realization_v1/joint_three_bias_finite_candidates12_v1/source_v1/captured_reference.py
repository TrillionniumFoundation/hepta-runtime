"""Source-bound saved pre-bias words; no reconstruction by q-minus-b."""
from common import need,parse,gunzip
from wordbox import word,value,add_word,key
from data import word as floatword
from limits import MAX_CAPTURED_RNE

def load_views(raw,w,x,old,summary,pins,auth,cost):
    cost["point_spool_gzip_decodes_started"]=cost.get("point_spool_gzip_decodes_started",0)+1
    s=parse(gunzip(raw,4*1024**2))
    cost["point_spool_gzip_decodes_completed"]=cost.get("point_spool_gzip_decodes_completed",0)+1
    n=len(x["states"]);ip=pins["incumbent_authority_pins"]
    need(s["schema"]=="captured-t4-fixed-terminal-point-spool-v1" and s["world"]==w
         and s["all_words_and_actions_align"] is True
         and s["state_order_sha256"]==summary["state_order_sha256"]
         and s["mask_sha256"]==summary["mask_sha256"],"complete original aligned point spool")
    need(s["source_roles"]==ip["point_source_roles"][w]
         and s["parent_bias_words"]==auth["point_domain"]["parent_bias_words"]
         and s["AXIS1_bias_words"]==auth["point_domain"]["AXIS1_bias_words"]
         and set(s["actual_actions"])==set(s["captured_model_actions"])=={"A","1"}
         and s["actual_actions"]==s["captured_model_actions"]
         and s["actual_actions"]["A"]==old["actions"]["A"]
         and all(len(v)==n for v in s["actual_actions"].values()) and len(s["views"])==n,
         "true retained t source and both full point action vectors")
    meta=auth["alignment_worlds"][w]
    need(meta["rows"]==n and meta["all_words_and_actions_align"] is True
         and meta["mask_sha256"]==summary["mask_sha256"]
         and meta["original_state_order_sha256"]==summary["state_order_sha256"],
         "original full-state alignment binding")
    for i,v in enumerate(s["views"]):
        need(set(v)=={"t3","fixed","mask"} and len(v["t3"])==3
             and v["mask"]==x["masks"][i] and set(v["fixed"])=={"0","4","5"},"complete t3 action view")
        for t in v["t3"]:word(t)
        for a in (0,4,5):
            need(word(v["fixed"][str(a)])==floatword(old["scores"]["A"][i][a]),
                 "same original fixed STOP/terminal words")
    return s["views"]

def actions(views,point,cost,check):
    b=tuple(word(v) for v in point["bias_word_tuple_hex"]);result=[]
    for i,v in enumerate(views):
        if i%32==0:check()
        q=[None]*6
        for a in (0,4,5):q[a]=value(word(v["fixed"][str(a)]))
        for j in range(3):
            cost["captured_RNE_additions_started"]=cost.get("captured_RNE_additions_started",0)+1
            need(cost["captured_RNE_additions_started"]<=MAX_CAPTURED_RNE,"fixed captured-prefix arithmetic cap")
            q[j+1]=value(add_word(word(v["t3"][j]),b[j]))
            cost["captured_RNE_additions_completed"]=cost.get("captured_RNE_additions_completed",0)+1
        best=None
        for a,legal in enumerate(v["mask"]):
            if legal and (best is None or q[a]>q[best]):best=a
        need(best is not None,"first legal first tie");result.append(best)
    return result
