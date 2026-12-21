"""Synthetic raw-word encoder; no model or oracle evaluation."""
import struct
from secant_layout import *

def output_bytes(n,e):
    return OUTPUT_HEADER_BYTES+n*OUTPUT_NODE_BYTES+e*OUTPUT_EDGE_BYTES+WORKSPACE_BYTES
def make_graph(nodes,commitments):
    if type(commitments) is not bytes or len(commitments)!=256:raise ValueError("eight commitments")
    n=len(nodes);e=sum(len(r["edges"]) for r in nodes)
    if not 1<=n<=MAX_STATES or not 0<=e<=MAX_EDGES:raise ValueError("finite graph bound")
    header=struct.pack("<16Q",MAGIC,1,n,e,96,32,output_bytes(n,e),
        sum(r["root"]!=0 for r in nodes),1,1,n,0,1,0,0,0)+commitments
    records=[];edges=[];cursor=0
    for i,r in enumerate(nodes):
        records.append(struct.pack("<12Q",i,i,0,cursor,len(r["edges"]),r["root"],
            r["v0"],r["v1"],r["f0"],r["y0"],r["yd"],0))
        for j,(child,before,after) in enumerate(r["edges"]):
            edges.append(struct.pack("<4Q",child,j,before,after))
        cursor+=len(r["edges"])
    return header+b"".join(records)+b"".join(edges),header,output_bytes(n,e)
def replace_word(raw,offset,value):
    if type(raw) is not bytes or not 0<=offset<=len(raw)-8 or offset%8:raise ValueError("aligned word")
    return raw[:offset]+struct.pack("<Q",value)+raw[offset+8:]
