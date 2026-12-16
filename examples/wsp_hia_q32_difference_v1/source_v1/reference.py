# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Independent exact oracle: Floyd-Warshall and a closed-form radius bound.
No Bellman-Ford, no binary search, no imported native code.
"""
import contract as c

def need(ok,message):
    if not ok:
        raise AssertionError(message)

def decode(graph,box,output_length=c.RESULT_BYTES):
    if len(graph)!=c.GRAPH_BYTES or len(box)!=c.BOX_BYTES or output_length!=c.RESULT_BYTES:
        return c.INVALID_EXTENT,None
    g,b=c.words(graph),c.words(box)
    if (g[0]!=c.GRAPH_MAGIC or g[1]!=1 or g[2]!=4 or g[3]>65535
        or g[4]!=32 or g[5]!=c.CAP or g[6]!=1):
        return c.INVALID_HEADER,None
    if g[7]!=0:
        return c.INVALID_PADDING,None
    if graph[64:96]==bytes(32):
        return c.INVALID_HEADER,None
    graph_edges=[]
    for k in range(16):
        cost,source=c.signed(g[12+2*k]),g[13+2*k]
        if g[3]&(1<<k):
            if not -c.CAP<=cost<=c.CAP:
                return c.INVALID_DOMAIN,None
            if source==0:
                return c.INVALID_HEADER,None
            graph_edges.append((k,k//4,k%4,cost,source))
        elif cost!=0 or source!=0:
            return c.INVALID_PADDING,None
    if b[0]!=c.BOX_MAGIC or b[1]!=1 or b[2] not in (1,2) or b[3]!=3 or b[5]!=32 or b[6]!=7:
        return c.INVALID_HEADER,None
    if b[4]>c.CAP:
        return c.INVALID_DOMAIN,None
    if b[7]!=0 or b[14]!=0 or b[15]!=0:
        return c.INVALID_PADDING,None
    ends=[c.signed(x) for x in b[8:14]]
    if any(not -c.CAP<=x<=c.CAP for x in ends):
        return c.INVALID_DOMAIN,None
    return c.RESULT_BYTES,{"edges":tuple(graph_edges),"lower":tuple(ends[::2]),
        "upper":tuple(ends[1::2]),"maximum":b[4],"mode":b[2],
        "source_digest":graph[64:96]}

def edges_at(data,radius=None):
    result=list(data["edges"])
    for j,(lo,hi) in enumerate(zip(data["lower"],data["upper"],strict=True)):
        if radius is not None:
            lo,hi=max(lo,-radius),min(hi,radius)
        result.extend(((16+2*j,0,j+1,hi,0),(17+2*j,j+1,0,-lo,0)))
    return tuple(result)

def all_pairs(edges):
    distance=[[0 if i==j else None for j in range(4)] for i in range(4)]
    for _,u,v,cost,_ in edges:
        if distance[u][v] is None or cost<distance[u][v]:
            distance[u][v]=cost
    for k in range(4):
        for i in range(4):
            for j in range(4):
                if distance[i][k] is not None and distance[k][j] is not None:
                    via=distance[i][k]+distance[k][j]
                    if distance[i][j] is None or via<distance[i][j]:
                        distance[i][j]=via
    return distance

def oracle(data):
    d=all_pairs(edges_at(data))
    if any(d[i][i]<0 for i in range(4)):
        return {"base_feasible":False,"radius":None,"feasible_within_maximum":False}
    need(all(x is not None for row in d for x in row),"finite box connects all four vertices")
    # A simple cycle containing added radius arcs visits reference 0 once.
    # It has one new arc with cost r, or two with cost 2r, never three.
    radius=max(0,*(-d[0][i] for i in range(1,4)),*(-d[i][0] for i in range(1,4)),
               *(-(d[i][j]//2) for i in range(1,4) for j in range(1,4)))
    need(0<=radius<=c.CAP,"finite original box bounds feasible norm")
    return {"base_feasible":True,"radius":radius,
            "feasible_within_maximum":radius<=data["maximum"]}

def expected_queries(data,answer):
    if not answer["feasible_within_maximum"] or data["mode"]==1:
        return 1
    low,high=0,data["maximum"]
    rounds=0
    while low<high:
        mid=(low+high)//2
        if mid>=answer["radius"]:
            high=mid
        else:
            low=mid+1
        rounds+=1
    return 2+rounds+int(answer["radius"]>0)

def verify_result(graph,box,status,output):
    expected,data=decode(graph,box,len(output))
    need(type(status) is int and 0<=status<=c.MAX_U64,"full u64 status required")
    need(status==expected,"status matches full input contract")
    if expected!=c.RESULT_BYTES:
        need(output==b"\xa5"*len(output),"admission refusal writes nothing")
        return {"admitted":False,"status":status}
    need(len(output)==512,"whole result frame")
    w=c.words(output);answer=oracle(data)
    kind=c.INFEASIBLE if not answer["feasible_within_maximum"] else (
        c.FEASIBLE if data["mode"]==1 else c.MINIMUM)
    radius=data["maximum"] if kind!=c.MINIMUM else answer["radius"]
    has_point=kind!=c.INFEASIBLE
    has_cycle=kind==c.INFEASIBLE or (kind==c.MINIMUM and radius>0)
    certificate_radius=data["maximum"] if kind==c.INFEASIBLE else radius-1 if has_cycle else 0
    need(w[:7]==(c.RESULT_MAGIC,1,kind,data["mode"],32,radius,expected_queries(data,answer)),
         "result header and exact query count")
    need(1<=w[6]<=44,"bounded solver queries")
    need(w[8:12]==(certificate_radius,int(has_point),int(has_cycle),1),"semantic flags")
    need(output[96:128]==bytes(32) and output[360:512]==bytes(152),
         "reserved bytes and all scratch words zero")
    need(output[128:160]==data["source_digest"],"bound source digest copied exactly")
    point=tuple(c.signed(x) for x in w[20:24])
    if has_point:
        need(point[0]==0 and max(map(abs,point))<=radius,"reference and radius")
        need(all(point[v]-point[u]<=cost for _,u,v,cost,_ in edges_at(data,radius)),
             "complete graph and clipped box feasibility")
    else:
        need(point==(0,0,0,0),"absent point canonical zeros")
    count=w[7]
    cycle=[]
    if has_cycle:
        need(1<=count<=4,"finite simple negative cycle")
        authority={edge[0]:edge for edge in edges_at(data,certificate_radius)}
        for j in range(count):
            edge_id,u,v,cost,source=w[24+5*j:29+5*j]
            row=(edge_id,u,v,c.signed(cost),source)
            need(edge_id in authority and row==authority[edge_id],"exact original edge/bound provenance")
            cycle.append(row)
        need(len({row[1] for row in cycle})==count,"simple cycle vertices")
        need(all(cycle[j][2]==cycle[(j+1)%count][1] for j in range(count)),"forward closed cycle")
        total=sum(row[3] for row in cycle)
        need(total<0 and c.signed(w[44])==total,"strict exact negative sum")
        # This certificate alone proves infeasibility at certificate_radius.
    else:
        need(count==0 and w[44]==0,"absent certificate canonical zeros")
    need(output[192+40*count:352]==bytes(160-40*count),"unused certificate slots zero")
    return {"admitted":True,"status":status,"kind":kind,"radius":radius,
        "solver_queries":w[6],"point":point if has_point else None,
        "cycle":cycle,"oracle":"exact_floyd_and_closed_form_radius",
        "minimum_proved":kind==c.MINIMUM}
