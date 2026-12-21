"""Byte-preserving subset preparation. No Fraction, potentials, reference, ELF or model calls."""
from pathlib import Path
import gzip,hashlib,json,stat,zipfile
BASE=Path("/home/agent/wsp601614-hia-source-restored-20261220-v2")
ROOT=BASE/"real_value_potential_bridge_source_v1"
CAUSAL=Path("/tmp/wsp601614-value177-causal-preparation-20261220-v1")
ORIGINAL=Path("/tmp/wsp601614-value177-ai395-retention-20261220-v1/actual_full_originals")
RECOVERED=Path("/tmp/wsp601614-causal-parameter-bridge-preparation-20261220-v1/recovered_originals")
DIAGNOSTIC=Path("/tmp/wsp601614-fixed177-causal-actual-20261220-v1")
SELECTED=((8,"old33_08_train_07"),(10,"old33_10_train_09"),(95,"exposed128_iid_46"))
ARMS=("reference_r3","native_final")
LAWS=("independent","learned")
def need(x,m):
    if not x:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p,expected=None):
    p=Path(p);s=p.stat();need(p.resolve()==p and stat.S_ISREG(s.st_mode) and s.st_nlink==1,"regular complete original")
    b=p.read_bytes();need(len(b)==s.st_size,"stable complete size")
    if expected:need(len(b)==expected["bytes"] and sha(b)==expected["sha256"],"original full pin "+str(p))
    return b
def obj(b,name):return json.loads(gzip.decompress(b) if name.endswith(".gz") else b)
def write_new(p,b):
    with p.open("xb") as f:f.write(b)
def main():
    need(not (ROOT/"SELECTED_ORIGINALS.zip").exists(),"create-only metadata preparation")
    source_binding=json.loads(read(CAUSAL/"original_inputs/INPUT_BYTES_BINDING.json"))
    original_manifest=json.loads(read(CAUSAL/"ORIGINAL_RESULTS_MANIFEST.json"))
    source_pins={x["name"]:x for x in source_binding["inventory"]}
    result_pins={x["name"]:x for x in original_manifest["files"]}
    need(len(source_pins)==414 and len(result_pins)==2904,"original complete namespaces")
    cases_raw=read(CAUSAL/"original_inputs/CASES_FROZEN.json",source_pins["CASES_FROZEN.json"])
    cases=json.loads(cases_raw)["cases"]
    details_raw=read(ORIGINAL/"work/scientific/ALL_CASE_DETAILS.json",result_pins["work/scientific/ALL_CASE_DETAILS.json"])
    details=json.loads(details_raw)
    need(len(cases)==len(details)==177,"fixed original case axes")
    payload={};origins={}
    def add(name,p,expected=None):
        need(name not in payload,"unique subset member")
        payload[name]=read(p,expected);origins[name]=str(p)
    add("provenance/INPUT_BYTES_BINDING.json",CAUSAL/"original_inputs/INPUT_BYTES_BINDING.json")
    add("provenance/ORIGINAL_RESULTS_MANIFEST.json",CAUSAL/"ORIGINAL_RESULTS_MANIFEST.json")
    add("provenance/CASES_FROZEN.json",CAUSAL/"original_inputs/CASES_FROZEN.json",source_pins["CASES_FROZEN.json"])
    for name in ["control/PROCESS_RECEIPT.json","work/scientific/RESULT.json","work/scientific/ALL_CASE_DETAILS.json"]:
        add("provenance/original/"+name,ORIGINAL/name,result_pins[name])
    add("provenance/NEGATIVE_ROOT_ID_BINDING.json",CAUSAL/"NEGATIVE_ROOT_ID_BINDING.json")
    add("provenance/CAUSAL_RESULT.json",DIAGNOSTIC/"RESULT.json",{"bytes":89710,"sha256":"59da61b1e126749ae73be2b2f5a6b83b9dd1ccf32a5dfd3cab5de0bac204c2f8"})
    add("provenance/CAUSAL_PROCESS_RECEIPT.json",DIAGNOSTIC/"PROCESS_RECEIPT.json")
    add("provenance/CAUSAL_ENTRY_RESULT.json",DIAGNOSTIC/"ENTRY_RESULT.json")
    add("provenance/frozen_value_core.py",BASE/"rawmass_bellman_source_v1/upstream/frozen_value_core.py",{"bytes":4912,"sha256":"b98f3c44bbb181f348d9e25e593ad2d160afbfb6a9ccd1af3d6e3c328e4e1314"})
    selected=[];graphs=[]
    for ordinal,cid in SELECTED:
        rec=cases[ordinal];detail=details[ordinal]
        need(rec["case_id"]==detail["case_id"]==cid and rec["root"]==detail["root"]==0,"fixed selected identity")
        wp=rec["world"];need(all(wp[k]==source_pins[wp["name"]][k] for k in ("bytes","name","sha256")),"world reference and original input namespace")
        name="selected/"+wp["name"];add(name,RECOVERED/wp["name"],wp)
        world=obj(payload[name],name);n=len(world["states"])
        need(set(world)=={"masks","public","raw_laws","root","states"} and len(world["masks"])==rec["states"]==detail["states"]==n and set(world["raw_laws"])==set(LAWS),"original raw world schema")
        need(world["root"]==0 and world["public"]["id"]==rec["public_id"],"public/root identity")
        action_members={};value_members={}
        for arm in ARMS:
            oldname="work/scientific/cases/%03d_%s/%s_ACTIONS.u8"%(ordinal,cid,arm)
            newname="selected/results/"+oldname
            add(newname,ORIGINAL/oldname,result_pins[oldname])
            actions=payload[newname];need(len(actions)==n,"complete original actions")
            action_members[arm]=newname
            for law in LAWS:
                key=arm+"/"+law;vp=detail["value_pins"][key];oldv="work/scientific/"+vp["path"]
                need(vp["bytes"]==result_pins[oldv]["bytes"] and vp["sha256"]==result_pins[oldv]["sha256"],"detail and result manifest exact value pin")
                newv="selected/results/"+oldv;add(newv,ORIGINAL/oldv,result_pins[oldv]);v=obj(payload[newv],newv)
                need(set(v)=={"case_id","arm","law","root","values_exact"} and v["case_id"]==cid and v["arm"]==arm and v["law"]==law and v["root"]==0 and len(v["values_exact"])==n and all(type(s) is str for s in v["values_exact"]),"value string extent only; no rational parse")
                value_members[key]=newv
                edge_count=0;degree=0;continuation=0;terminal=0
                for i,action in enumerate(actions):
                    need(action<6 and world["masks"][i][action] is True,"saved legal action metadata")
                    tick=world["states"][i]["tick"];need(type(tick) is int and 0<=tick<=6,"clock metadata")
                    if action in (0,4,5):
                        terminal+=1
                    else:
                        row=world["raw_laws"][law]["edges"][i][action-1]
                        need(type(row) is list and 0<len(row)<=64,"selected edge extent")
                        continuation+=1;edge_count+=len(row);degree=max(degree,len(row))
                        for edge in row:
                            need(type(edge) is list and len(edge)==3 and type(edge[1]) is int,"edge tuple metadata")
                            child=edge[1];need(i<child<n and world["states"][child]["tick"]==tick+1,"unchanged strict original topology")
                for mode in ("lower","upper"):
                    graphs.append({"case_ordinal":ordinal,"case_id":cid,"law":law,"arm":arm,"mode":mode,"states":n,"edges":edge_count,"max_degree":degree,"terminal_rows":terminal,"continuation_rows":continuation,"wire_bytes":384+64*n+24*edge_count,"expected_output_bytes":256+576*n+2144,"actual_output_bytes":256+576*n+2144,"trusted_header_bytes":384})
        selected.append({"ordinal":ordinal,"case_id":cid,"states":n,"root":0,"public_id":rec["public_id"],"cohort":rec["cohort"],"source_group":rec["source_group"],"world_index":rec["world_index"],"world_member":name,"actions":action_members,"values":value_members})
    # Preserve fixed world/law/arm/mode order, independent of metadata loop ordering.
    rank={cid:i for i,(_,cid) in enumerate(SELECTED)}
    graphs.sort(key=lambda g:(rank[g["case_id"]],LAWS.index(g["law"]),ARMS.index(g["arm"]),("lower","upper").index(g["mode"])))
    totals={"unique_worlds":len(selected),"unique_states":sum(x["states"] for x in selected),"saved_policy_law_value_vectors":12,"saved_value_string_count":sum(x["states"] for x in selected)*4,"graphs":len(graphs),"native_rows":sum(g["states"] for g in graphs),"native_edges":sum(g["edges"] for g in graphs),"graph_inputs_bytes":sum(g["wire_bytes"] for g in graphs),"trusted_headers_bytes":sum(g["trusted_header_bytes"] for g in graphs),"one_output_set_bytes":sum(g["actual_output_bytes"] for g in graphs)}
    totals["input_plus_reference_and_actual_bytes"]=totals["graph_inputs_bytes"]+totals["trusted_headers_bytes"]+2*totals["one_output_set_bytes"]
    need(totals["unique_states"]==1621 and totals["saved_value_string_count"]==6484 and totals["native_rows"]==12968 and len(graphs)==24,"predeclared exact support counts")
    manifest={"schema":"hepta.rawmass.saved-value-subset-metadata.v1","scope":"original byte subset and shape/topology counting only","root_source_key":"wsp601614-fixed177-saved-negative-witness-20261220-v1","original_models":{"reference_r3":"90bfccc4a25c7facf56fa960f6cd613ee994602a7ed7cc97b3e9ec8ea80b1aff","native_final":"fcfcab250494f24bdbf63d086aa6b8246ac35e13f4978cfb432eb033feb29348"},"original_input_bundle_pin":source_binding["bundle"],"entire_original_input_bundle_reread_here":False,"selected":selected,"graphs":graphs,"totals":totals,"scientific_calls":{"Fraction_parse":0,"floor_ceil":0,"reference":0,"native":0,"Actor":0,"DP":0},"files":[{"name":n,"original_path":origins[n],"bytes":len(v),"sha256":sha(v)} for n,v in sorted(payload.items())]}
    mr=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
    archive=ROOT/"SELECTED_ORIGINALS.zip"
    with zipfile.ZipFile(archive,"x",zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n,v in sorted(payload.items()):z.writestr(n,v)
        z.writestr("SUBSET_MANIFEST.json",mr)
    with zipfile.ZipFile(archive) as z:
        need(z.testzip() is None and len(z.namelist())==len(payload)+1,"complete subset zip")
        for n,v in payload.items():need(z.read(n)==v,"whole selected member readback")
        need(z.read("SUBSET_MANIFEST.json")==mr,"whole metadata readback")
    write_new(ROOT/"INPUT_METADATA_ADMISSION.json",mr)
    print(json.dumps({"metadata":str(ROOT/"INPUT_METADATA_ADMISSION.json"),"sha256":sha(mr),"archive_bytes":archive.stat().st_size,"archive_sha256":sha(read(archive)),"members":len(payload)+1,"totals":totals,"scientific_calls":manifest["scientific_calls"]},indent=2))
if __name__=="__main__":main()
