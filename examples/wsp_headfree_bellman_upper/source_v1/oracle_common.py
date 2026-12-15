"""Oracle-only counters and output; the original shared helpers remain unchanged."""
from audit_common import (Path,PurePosixPath,F,hashlib,json,math,os,stat,struct,time,
 WORLDS,LAWS,TERMINAL,PUBLIC_GLOBAL,ALL_PRIVATE,MAX_FILE,MAX_FRACTION_BITS,
 need,sha,canonical,digest,record,parse,integer,boolean,number,word,fword,exact,
 bounded_fraction,vector_report,stable_id,regular_bytes,syncdir,relative,durable_bytes,
 encoded,Ledger)
import gzip
PRIVATE_SELECTED=("INPUTS.json","learned_VALUES.json","independent_VALUES.json")
MAX_OUTPUT_TOTAL=32*1024*1024
CAPS={"worlds_started":32,"worlds_completed":32,"states_loaded":15066,
 "data_file_reads_started":134,"data_file_reads_completed":134,
 "public_data_reads_started":38,"public_data_reads_completed":38,
 "private_member_reads_started":96,"private_member_reads_completed":96,
 "data_payload_bytes_completed":32227834,"legal_mask_rows":15066,
 "consumed_view_rows":15066,"cached_A_action_rows":30132,
 "law_state_rows_started":30132,"law_state_rows_completed":30132,
 "baseline_value_residual_rows":30132,"baseline_flow_residual_rows":30132,
 "source_edges":32486,"source_legal_actions":113374,"continuation_rows":22978,
 "source_probability_normalizations":32486,"source_fee_products":32486,
 "selected_baseline_edge_flows":32486,"baseline_value_edge_products":32486,
 "oracle_DP_call_intents":64,"oracle_DP_calls_returned":64,
 "oracle_DP_state_updates":30132,"oracle_DP_action_evaluations":113374,
 "oracle_DP_edge_products":32486,"oracle_certificate_state_rows":30132,
 "oracle_certificate_action_inequalities":113374,"oracle_certificate_edge_products":32486,
 "oracle_all_state_A_dominance_checks":30132,
 "candidate_label_checks":15066,"fixed_label_advantage_checks":2,
 "fixed_label_advantage_edge_products":128}
ZERO_CALLS=("model_forward_calls","hidden_extraction_calls","checkpoint_decodes",
 "checkpoint_writes","solver_calls","gradient_updates","native_calls",
 "new_occupancy_solver_calls","state_enumerations","new_schedule_calls",
 "model_candidates_created","compiler_calls","new_parameter_edits",
 "new_model_candidate_policy_search","new_policy_deployment_or_adoption")
def fresh_counts():
    d={k:0 for k in CAPS};d.update({k:0 for k in ZERO_CALLS})
    d.update(private_zip_hash_passes_started=0,private_zip_hash_passes_completed=0,
      private_zip_bytes_hashed=0,private_central_directory_entries=0,
      selected_private_CRC_completed=0,JSON_decodes_started=0,
      JSON_decodes_completed=0,source_reads=0,program_metadata_reads=0,
      program_metadata_bytes=0,public_writes_started=0,private_writes_started=0,
      public_writes_completed=0,private_writes_completed=0,evidence_bytes_completed=0,
      gzip_compressions=0,uncompressed_evidence_bytes=0)
    return d
def bump(c,key,n=1):
    need(type(n) is int and n>=0,"counter increment")
    c[key]+=n
    if key in CAPS:need(c[key]<=CAPS[key],"counter cap: "+key)
def action_word_sha(labels):
    return sha(b"".join(struct.pack("<q",integer(a,0,5)) for a in labels))
class Output:
    """Create-only 32MiB payload cap, 1.5MiB public cap, 16MiB per file."""
    def __init__(self,root,c):
        self.root=Path(root);self.c=c;self.files={}
        self.bytes=0;self.public_bytes=0
        self.root.mkdir(exist_ok=False);syncdir(self.root.parent);syncdir(self.root)
        for name in ("private","worlds","progress"):
            (self.root/name).mkdir(exist_ok=False)
        syncdir(self.root)
    def raw(self,name,raw):
        p=relative(name);private=p.parts[0]=="private"
        need(len(p.parts)<=2 and (len(p.parts)==1 or
             p.parts[0] in ("private","worlds","progress")),"flat evidence role")
        need(name not in self.files and type(raw) is bytes,"create-only bytes")
        need(self.bytes+len(raw)<=MAX_OUTPUT_TOTAL,"payload total cap")
        if not private:need(self.public_bytes+len(raw)<=1536*1024,"public payload cap")
        prefix="private" if private else "public"
        bump(self.c,prefix+"_writes_started")
        rr=durable_bytes(self.root/name,raw);self.bytes+=len(raw)
        if not private:self.public_bytes+=len(raw)
        self.files[name]=rr
        bump(self.c,prefix+"_writes_completed")
        bump(self.c,"evidence_bytes_completed",len(raw))
        return rr
    def save(self,name,obj):
        raw=encoded(obj);bump(self.c,"uncompressed_evidence_bytes",len(raw))
        need(self.c["uncompressed_evidence_bytes"]<=64*1024*1024,
             "uncompressed evidence cap")
        if name.endswith(".gz"):
            need(name.startswith("private/"),"only private evidence compressed")
            bump(self.c,"gzip_compressions");raw=gzip.compress(raw,compresslevel=6,mtime=0)
        return self.raw(name,raw)
