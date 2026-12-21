"""After-only bounded metadata census. Does not import or call any target decoder/math."""
from pathlib import Path
from collections import Counter
import hashlib,json,struct,time

P=Path("/tmp/wsp601614-fixed-rows-real319-composition-preparation-20261221-v2")
O=Path("/tmp/wsp601614-real319-v2-failed-originals-20261221-v1")
MAX_FILES=23
MAX_READ_BYTES=43000000

def sha(b):
    return hashlib.sha256(b).hexdigest()
def j(b):
    return json.loads(b,parse_float=str,parse_constant=lambda s: (_ for _ in ()).throw(ValueError(s)))
def main():
    began=time.process_time_ns()
    proto_raw=(P/"PROTOCOL_FROZEN.json").read_bytes()
    assert sha(proto_raw)=="d00e154e14cac9b86b81a549d59a8a7b6e9698aaf8a46082a2238bc934c593d8"
    p=j(proto_raw)
    files=[]
    def get(pin):
        assert len(files)<MAX_FILES
        b=Path(pin["path"]).read_bytes()
        assert len(b)==pin["bytes"] and sha(b)==pin["sha256"]
        files.append({"path":pin["path"],"bytes":len(b),"sha256":sha(b)})
        assert sum(x["bytes"] for x in files)<=MAX_READ_BYTES
        return b
    geometry=j(get(p["row_data"]["geometry"]))
    index=j(get(p["row_data"]["state_index"]))
    active=tuple(i for i,f in enumerate(geometry["families"]) if f["original_rank_interval"] is not None)
    assert active==tuple(c for c in range(98) if c not in (25,29,78))
    totals=Counter()
    row_counts=[Counter() for _ in range(3)]
    kinds=Counter()
    per_state=[]
    bad_suffix_metadata=[]
    state_indices=[]
    for pg in range(10):
        raw=get(p["row_data"]["state_%02d"%pg])
        n=min(32,319-pg*32)
        assert len(raw)==64+n*28416
        for within in range(n):
            s=pg*32+within
            off=64+within*28416
            state=raw[off:off+28416]
            assert sha(state)==index["locations"][s]["sha256"]
            assert struct.unpack_from("<8sHHH",state)==(b"S147STA1",1,s,95)
            state_indices.append(s)
            one={"state":s,"rows":[],"kinds":{}}
            for r in range(3):
                h=struct.unpack_from("<8B",state,496+r*1176)
                axis,target,winner,allowed,present,suffix,reserved0,reserved1=h
                assert (axis,target,reserved0,reserved1)==(r,r+1,0,0)
                assert allowed in (0,1) and present in (0,1) and suffix in (0,1)
                if suffix!=int(bool(present) and any(c//49==r and c%49<48 for c in active)):
                    bad_suffix_metadata.append([s,r,list(h)])
                row_counts[r].update(cache_rows=1,threshold_rows=present,suffix_rows=suffix,target_legal=allowed)
                totals.update(cache_rows=1,threshold_rows=present,suffix_rows=suffix,
                              product_words=48,prefix_words=49)
                one["rows"].append({"row":r,"allowed":allowed,"threshold_present":present,"has_suffix":suffix})
            sk=Counter()
            for k,c in enumerate(active):
                axis,kind,flags=struct.unpack_from("<HBB",state,4096+k*256)
                assert axis==c and kind in (1,2,3,4,5) and 0<=flags<=7
                sk[kind]+=1
                kinds[kind]+=1
            one["kinds"]={str(k):v for k,v in sorted(sk.items())}
            per_state.append(one)
            totals.update(states=1,family_records=95,hidden_words=48,fixed_terminal_words=3,saved_score_words=6)
    assert state_indices==list(range(319))
    inv=Counter()
    for part in range(5):
        raw=get(p["evidence_groups"]["inverse18117"]["part_%02d"%part])
        n=min(4095,18117-part*4095)
        assert len(raw)==64+n*1024
        for q in range(n):
            header=struct.unpack_from("<8s11Q",raw,64+q*1024)
            assert header[:2]==(b"I64CMP01",1)
            ordinal,state,row,phase,feature=header[2:7]
            assert ordinal==inv["records"] and phase in (0,1,2)
            inv["records"]+=1
            inv["phase_%d"%phase]+=1
            inv["actual_suffix_dependency_records"]+=int(phase!=0)
    proj=Counter()
    for part in range(5):
        raw=get(p["evidence_groups"]["project9093"]["part_%02d"%part])
        n=min(2048,9093-part*2048)
        assert len(raw)==64+n*1648
        for q in range(n):
            header=struct.unpack_from("<8sQHHBBHQ32s",raw,64+q*1648)
            magic,ordinal,state,coordinate,kind=header[:5]
            assert magic==b"H26R1471" and ordinal==proj["records"] and kind in (1,3)
            proj["records"]+=1
            proj["kind_%d"%kind]+=1
    report={
       "scope":"after-only fixed record headers and counts; numerical payloads not evaluated",
       "target_decoder_imports":0,"target_decoder_calls":0,"target_calls":0,
       "reference_or_projection_or_inverse_or_dot_calls":0,
       "fixed_caps":{"files":MAX_FILES,"raw_bytes":MAX_READ_BYTES,"state_records":319,"row_headers":957,"family_headers":30305,"inverse_headers":18117,"projection_headers":9093},
       "files":files,"actual_read_bytes":sum(x["bytes"] for x in files),
       "active_axis":list(active),"active_per_Q_row":[sum(c//49==r for c in active) for r in range(3)],
       "totals":dict(totals),"rows":[dict(x) for x in row_counts],
       "family_kinds":{str(k):v for k,v in sorted(kinds.items())},
       "suffix_metadata_mismatches":bad_suffix_metadata,
       "old_inverse_header_counts":dict(inv),"old_projection_header_counts":dict(proj),
       "failing_v2_aggregate":{
         "states":{"frozen":319,"observed":totals["states"]},
         "suffix_rows":{"frozen":192,"observed":totals["suffix_rows"]},
         "family_records":{"frozen":30305,"observed":totals["family_records"]},
         "threshold_rows":{"frozen":192,"observed":totals["threshold_rows"]},
         "expected_output_bytes":{"frozen":832016,"layout":64+totals["states"]*(64+3*(64+776+8))}
       },
       "counts_consistency":{
         "suffix_bias":inv["phase_0"]==totals["suffix_rows"],
         "suffix_products":inv["phase_1"]==totals["suffix_rows"]*47,
         "prefix_calls":inv["phase_2"]==kinds[1]+kinds[2],
         "projection_calls":proj["records"]==kinds[1]+kinds[3],
         "product_projection":proj["kind_1"]==kinds[1],
         "bias_projection":proj["kind_3"]==kinds[3],
         "nonprojection_families":totals["family_records"]-proj["records"]==21212
       },
       "cpu_ns":time.process_time_ns()-began
    }
    out=O/"BOUNDED_HEADER_CENSUS.json"
    raw=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
    with out.open("xb") as f:f.write(raw)
    per=(json.dumps(per_state,indent=2,sort_keys=True)+"\n").encode()
    with (O/"STATE_HEADER_COUNT_ROWS.json").open("xb") as f:f.write(per)
    print(json.dumps({k:report[k] for k in ("scope","actual_read_bytes","totals","rows","family_kinds","old_inverse_header_counts","old_projection_header_counts","failing_v2_aggregate","counts_consistency","cpu_ns")}))
    print(json.dumps({"report":{"path":str(out),"bytes":len(raw),"sha256":sha(raw)},"state_rows":{"bytes":len(per),"sha256":sha(per)}}))
if __name__=="__main__":
    main()
