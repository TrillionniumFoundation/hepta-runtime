"""Load the pinned original exact row dataset and local H; no model or graph input."""
import gzip,io
from pathlib import Path
from fractions import Fraction as F
from typing import NamedTuple
from capture_io import need,parse,read_exact,record,canonical,sha
class Row(NamedTuple):
    flat:int
    target:int
    competitor:int
    strict:bool
    m:F
def load(plan,pins,np,c,check):
    root=Path(plan["paths"]["old_LP_output"]);old=pins["old_LP_files"]
    result=parse(read_exact(root/"RESULTS.json",old["RESULTS.json"]))
    manifest=parse(read_exact(root/"OUTPUT_MANIFEST.json",old["OUTPUT_MANIFEST.json"]))
    c["old_LP_metadata_reads"]+=2
    need(result["request_id"]==pins["old_LP_request_id"]
         and result["source_seal"]["sha256"]==pins["old_LP_source_seal"]
         and result["status"]=="EXACT_REAL_CLOSED_LABEL_BOX_EXCLUDED"
         and result["counts"]["candidate_encodings_started"]==result["counts"]["complete_original_Actor_calls"]==0,
         "original unique negative experiment")
    rowpin=old["private/ORIGINAL_ROWS.jsonl.gz"]
    need(manifest["files"]["private/ORIGINAL_ROWS.jsonl.gz"]==rowpin
         and manifest["files"]["RESULTS.json"]==old["RESULTS.json"],"original row/result manifest")
    cb=pins["capture_binding"];base=Path(plan["paths"]["capture_root"])
    cap=parse(read_exact(base/"RESULTS.json",cb["RESULTS.json"]))
    cm=parse(read_exact(base/"OUTPUT_MANIFEST.json",cb["OUTPUT_MANIFEST.json"]))
    need(cap["request_id"]==cb["request_id"] and cap["source_seal"]["sha256"]==cb["source_seal_sha256"]
         and cap["profile"]==cb["profile"] and cap["status"]==
         "BASELINE_WORD_GATE_PASS_FEATURE_CACHE_READY_NO_CANDIDATE","same local capture owner")
    worlds=[f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16)]
    need([r["world"] for r in cap["worlds"]]==worlds,"same32 world order")
    hh=[];yy=[];offsets={};locations=[];total=0
    for r in cap["worlds"]:
        check();world=r["world"];n=r["states"];offsets[world]=total
        hn=f"private/{world}.H49.f64";yn=f"private/{world}.target.i64"
        need(cb["files"][hn]==cm["files"][hn]==r["H"] and cb["files"][yn]==cm["files"][yn]==r["target"],"same64 cache identities")
        c["H_file_reads_started"]+=1
        b=read_exact(base/hn,cb["files"][hn]);h=np.frombuffer(b,dtype="<f8").reshape(n,49).copy()
        c["H_file_reads_completed"]+=1;c["H_words_decoded"]+=n*49;c["H_bytes_read"]+=len(b)
        b=read_exact(base/yn,cb["files"][yn]);y=np.frombuffer(b,dtype="<i8").copy()
        c["target_file_reads"]+=1;c["target_words_decoded"]+=n
        need(h.shape==(n,49) and y.shape==(n,) and np.isfinite(h).all()
             and np.all(np.abs(h[:,:48])<=1) and h[:,48].tobytes()==np.ones(n,dtype="<f8").tobytes()
             and np.all((0<=y)&(y<6)),"original finite49-feature/label cache")
        hh.append(h);yy.append(y);locations.extend((world,i) for i in range(n));total+=n
    need(total==15066 and c["H_bytes_read"]==5905872,"complete retained cache")
    h=np.concatenate(hh);labels=np.concatenate(yy);h.flags.writeable=labels.flags.writeable=False
    packed=read_exact(root/"private/ORIGINAL_ROWS.jsonl.gz",rowpin)
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as f:b=f.read(32*1024*1024+1)
    c["original_row_table_decodes"]+=1
    need(record(b)==pins["old_problem_uncompressed_rows"],"same exact original row bytes")
    lines=b.splitlines();need(len(lines)==18655,"fixed18655 original rows")
    rows=[]
    for index,line in enumerate(lines):
        if index%256==0:check()
        r=parse(line);flat=r["flat"];y,j=r["target"],r["competitor"]
        need(r["row"]==index and type(flat) is int and 0<=flat<15066
             and list(locations[flat])==r["location"] and int(labels[flat])==y
             and type(y) is int and type(j) is int and 0<=y<6 and 0<=j<6 and y!=j
             and (y in (1,2,3) or j in (1,2,3)) and r["strict"] is (j<y),
             "same target/competitor/index/first-tie constraint")
        m=F(r["m_exact"]);need(str(m)==r["m_exact"],"original canonical exact margin")
        rows.append(Row(flat,y,j,j<y,m));c["original_rows_loaded"]+=1
    need(result["row_assembly"]["rows"]==len(rows) and result["row_assembly"]["fixed_terminal_rows"]==22966
         and result["row_assembly"]["original_exact_rhs_used"] is True,"original fixed/fixed checks retained")
    raw=read_exact(plan["paths"]["parent_gzip"],pins["parent_gzip"])
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:b=f.read(2*1024*1024+1)
    need(len(b)<=2*1024*1024,"bounded original A decode");c["parent_gzip_decodes"]+=1
    parent=parse(b);need(record(canonical(parent).encode())==pins["parent_canonical"],"same full A canonical")
    return {"H":h,"labels":labels,"locations":locations,"rows":rows,"parent":parent,
            "original_exact_row_data":pins["old_problem_uncompressed_rows"],
            "fixed_fixed_pass_transferred_from_original_source":True}
