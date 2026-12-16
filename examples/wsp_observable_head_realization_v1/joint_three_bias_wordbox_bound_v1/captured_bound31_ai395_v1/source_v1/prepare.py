"""Rebuild only immutable graph rows and retain saved t3 views; no new value DP."""
import hashlib,struct
from fractions import Fraction as F
from common import need,parse,gunzip
from capture_io import load_world
from value_core import prepare_law
from wordbox import word,value
from limits import WORLD_ORDER,LAWS,TOTAL_STATES

def hexfloat(x):
    return format(struct.unpack("<Q",struct.pack("<d",float(x)))[0],"016x")
def build(reader,pins,auth,c,check):
    worlds={};total_actions=0;total_edges=0
    for w in WORLD_ORDER:
        check()
        x,old,summary=load_world(reader,w,c,check)
        b=reader.take(w+"/POINTS",False)
        c["point_gzip_decodes_started"]+=1
        s=parse(gunzip(b,4*1024*1024));c["point_gzip_decodes_completed"]+=1
        n=len(x["states"])
        need(s["schema"]=="captured-t4-fixed-terminal-point-spool-v1"
             and s["world"]==w and s["all_words_and_actions_align"] is True
             and s["state_order_sha256"]==summary["state_order_sha256"]
             and s["mask_sha256"]==summary["mask_sha256"],
             "same actual whole-point spool and original source order")
        need(s["source_roles"]==pins["point_source_roles"][w]
             and s["parent_bias_words"]==auth["point_domain"]["parent_bias_words"]
             and s["AXIS1_bias_words"]==auth["point_domain"]["AXIS1_bias_words"],
             "true saved t prefix and complete original support identity")
        need(set(s["actual_actions"])==set(s["captured_model_actions"])=={"A","1"}
             and s["actual_actions"]==s["captured_model_actions"]
             and s["actual_actions"]["A"]==old["actions"]["A"]
             and all(len(z)==n for z in s["actual_actions"].values())
             and len(s["views"])==n,"whole saved point vectors; no RNE replay")
        meta=auth["alignment_worlds"][w]
        need(meta["rows"]==n and meta["all_words_and_actions_align"] is True
             and meta["mask_sha256"]==summary["mask_sha256"]
             and meta["original_state_order_sha256"]==summary["state_order_sha256"],
             "original complete alignment row count and hashes")
        for i,v in enumerate(s["views"]):
            if i%32==0:check()
            need(set(v)=={"t3","fixed","mask"} and v["mask"]==x["masks"][i]
                 and len(v["t3"])==3 and set(v["fixed"])=={"0","4","5"},
                 "complete captured-prefix action view")
            for t in v["t3"]:value(word(t))
            for a in (0,4,5):
                need(v["fixed"][str(a)]==hexfloat(old["scores"]["A"][i][a]),
                     "unchanged original terminal/STOP score words")
            for tag in ("A","1"):
                a=s["actual_actions"][tag][i]
                need(type(a) is int and 0<=a<6 and v["mask"][a],"retained legal point action")
        laws={}
        for law in LAWS:
            g=prepare_law(x["raw"][law],x["states"],x["masks"],c)
            rows=[]
            for i in range(n):
                need(g["rewards"][i][0]==0,"original STOP terminal payoff zero")
                row={}
                for a,legal in enumerate(x["masks"][i]):
                    if not legal:continue
                    total_actions+=1
                    if a in (0,4,5):
                        row[a]=(g["rewards"][i][a],())
                    else:
                        ee=g["edges"][i][a]
                        edges=tuple((child,p) for p,child,fee in ee)
                        reward=-sum((p*fee for p,child,fee in ee),F(0))
                        need(sum((p for _,p in edges),F(0))==1,
                             "normalized original law, per-edge expected fee")
                        row[a]=(reward,edges);total_edges+=len(ee)
                rows.append(row)
            laws[law]=tuple(rows);del g
        worlds[w]={"views":tuple(s["views"]),"laws":laws,
                   "state_order_sha256":summary["state_order_sha256"],
                   "mask_sha256":summary["mask_sha256"],
                   "source_roles":{k:pins["roles"][w+"/"+k] for k in
                                   ("INPUTS","FORWARD","SUMMARY","POINTS")}}
        c["prepared_worlds"]+=1
        del x,old,summary,s,b
    reader.finish(pins)
    need(c["retained_state_rows_validated"]==TOTAL_STATES
         and c["prepared_worlds"]==32 and c["worlds_loaded"]==32
         and c["law_graphs_validated"]==64 and total_actions==113374
         and total_edges==c["all_action_edges_validated"]==32486,
         "exact complete retained domain before first new upper DP")
    c["source_legal_actions"]=total_actions
    c["source_normalizations"]=c["source_fee_products"]=total_edges
    return worlds
