"""Canonical exposure catalogue of existing public JSON, with source multiplicity."""
from collections import Counter, defaultdict
from pathlib import Path
import ast, hashlib, json, re
from catalog_common import (LIMITS, need, canonical, identity, parse, put, write_new,
                            checked_file)
from recover import read_container

# The body is verbatim from the immutable original holdout source. At execution
# its AST is compared with that SHA-verified source. Nothing else is imported
# or executed from the original module.
def schedule_signature(public):
    return json.dumps({k:v for k,v in public.items() if k not in ("id","packets","packet_sha256")},sort_keys=True,separators=(",",":"))

def verify_signature_source(original_bytes):
    def function(source):
        tree=ast.parse(source)
        rows=[n for n in tree.body if isinstance(n,ast.FunctionDef)
              and n.name=="schedule_signature"]
        need(len(rows)==1,"exactly one original signature definition")
        return ast.dump(rows[0],include_attributes=False)
    need(function(original_bytes.decode("utf-8"))==
         function(Path(__file__).read_text(encoding="utf-8")),
         "pure original schedule_signature AST identity")
    return dict(original_full_source=identity(original_bytes),
                original_module_imported=False,original_generator_called=False,
                function_AST_equal=True)

def inspect_public(public, pins, budget):
    need(type(public) is dict,"public object")
    need(set(public)==set(pins["required_physical_fields"]+pins["excluded_fields_only"]),
         "exact original public key set; no extra discarded physical field")
    need(type(public["id"]) is str and len(public["id"])<=1024,"public id")
    need(type(public["schema"]) is str and 0<len(public["schema"])<=256,"public schema")
    deadline=public["deadline"]
    need(type(deadline) is int and 1<=deadline<=64,"bounded original deadline")
    for key in ("duration","drive","reliability","read_price","read_delay",
                "packets","packet_sha256"):
        need(type(public[key]) is list and len(public[key])==deadline,
             "original six-array/public vector lengths")
    # allow_nan=False rejects infinities too; numeric types/values are not
    # rounded, normalized, imputed, or replaced.
    raw=canonical(public); need(len(raw)<=32768,"public record cap")
    budget.add("schedule_signature_calls_started",1,4160)
    sig=schedule_signature(public)
    need(len(sig.encode("utf-8"))<=8192,"physical signature cap")
    physical=parse(sig.encode(),8192)
    need(set(physical)==set(pins["required_physical_fields"]),"all physical fields retained")
    return sig,identity(raw)["sha256"]

class Catalogue:
    def __init__(self,pins,budget):
        self.pins=pins; self.budget=budget; self.records=[]; self.signatures={}
        self.hash_to_signature={}; self.by_cohort=defaultdict(list)
        self.original_training={}; self.registry_original={}; self.prepared_training={}
        self.registry=None; self.source_counts={}; self.crosschecks=[]
    def add(self,public,origin,cohort,fit=None,split=None,domain=None):
        self.budget.add("public_record_attempts",1,4160)
        sig,public_hash=inspect_public(public,self.pins,self.budget); digest=hashlib.sha256(sig.encode()).hexdigest()
        if digest in self.hash_to_signature:
            need(self.hash_to_signature[digest]==sig,"signature SHA256 collision")
        self.hash_to_signature[digest]=sig
        index=len(self.records)
        rec=dict(occurrence=index,origin=origin,cohort=cohort,fit=fit,split=split,
                 domain=domain,public_id=public["id"],public_canonical_sha256=public_hash,
                 physical_signature_sha256=digest)
        self.records.append(rec)
        self.signatures.setdefault(sig,[]).append(index)
        self.by_cohort[cohort].append(sig)
        self.budget.add("public_signatures_completed",1,4160)
        return sig,rec
    def unique_map_add(self,mapping,key,sig,label):
        need(key not in mapping,label+" duplicate original row key")
        mapping[key]=sig
    def add_archive(self,archive,files):
        cohort=archive["id"]+"_archive"
        for name in sorted(files):
            raw=checked_file(files[name],next(x for x in archive["public_members"]
                             if x["path"]==name),32768)
            public=parse(raw,32768)
            if archive["id"]=="training":
                m=re.fullmatch(r"fit_(11|23|37|53|71)/data/(train|validation)_fit\1_\d{4}/public.json",name)
                need(m is not None,"original training public path")
                fit,split=int(m[1]),m[2]; domain=None
            else:
                m=re.fullmatch(r"confirmation/(iid|ood)_fit(11|23|37|53|71)_\d{4}/public.json",name)
                need(m is not None,"original confirmation public path")
                fit,split,domain=int(m[2]),"confirmation",m[1]
            sig,_=self.add(public,dict(kind="archive_member",archive=archive["id"],
                      path=name,original_member=identity(raw)),cohort,fit,split,domain)
            if archive["id"]=="training":
                self.unique_map_add(self.original_training,(fit,split,public["id"]),sig,"training")
        self.source_counts["archive:"+archive["id"]]=len(files)
    def add_container(self,spec,path):
        raw=read_container(path,spec["compression"],spec["json_expansion_cap_bytes"],self.budget)
        obj=parse(raw,spec["json_expansion_cap_bytes"])
        fmt=spec["format"]
        if fmt=="registry":
            need(type(obj) is dict and obj["canonical_schedule_fields"]==
                 self.pins["required_physical_fields"],"original registry fields")
            rows=obj["entries"]; self.registry=obj
        elif fmt=="worlds_object":
            need(type(obj) is dict and "worlds" in obj,"worlds container")
            rows=obj["worlds"]
        else:
            need(fmt in ("public_list","wrapped_public_list"),"registered container shape")
            rows=obj
        need(type(rows) is list and len(rows)==spec["expected_count"],"frozen container row count")
        for i,row in enumerate(rows):
            fit,split,domain=spec.get("fit"),spec.get("split"),spec.get("domain")
            extra={}
            if fmt=="registry":
                need(type(row) is dict,"registry entry")
                public=row["world"]; fit=row["fit"]; split=row["split"]
                extra=dict(registry_source=row["source"],registry_schedule_sha256=row["schedule_sha256"])
            elif fmt=="wrapped_public_list":
                need(type(row) is dict and "public" in row,"wrapped public row")
                public=row["public"]; domain=row["split"]
                need(domain in ("iid","ood"),"original fresh split")
                split="exposed_fresh"
            else:
                public=row
            sig,rec=self.add(public,dict(kind="container_record",source_id=spec["source_id"],
                         record_index=i,**extra),spec["cohort"],fit,split,domain)
            if fmt=="registry":
                need(rec["physical_signature_sha256"]==row["schedule_sha256"],
                     "original registry exact content signature")
                if row["source"]=="original_inputs":
                    self.unique_map_add(self.registry_original,(fit,split,public["id"]),sig,"registry")
            if spec["cohort"]=="prepared_original_train":
                self.unique_map_add(self.prepared_training,(fit,"train",public["id"]),sig,"prepared")
        self.source_counts[spec["source_id"]]=len(rows)
        put(path.parent.parent/"container_receipts"/(spec["source_id"]+".json"),
            dict(source_id=spec["source_id"],format=fmt,rows=len(rows),
                 uncompressed_json=identity(raw),new_generation=False))
    def check(self,label,actual,expected):
        need(actual==expected,label)
        self.crosschecks.append(dict(check=label,passed=True))
    def finish(self,root):
        counts={k:len(v) for k,v in sorted(self.by_cohort.items())}
        self.check("complete occurrence counts by fixed source cohort",counts,self.pins["expected_occurrences"])
        self.check("full occurrence budget",len(self.records),4160)
        self.check("original training archive contains 400 rows",len(self.original_training),400)
        self.check("registry original TRAIN/VAL exactly equals original 400 archive publics",
                   self.registry_original,self.original_training)
        archive_train={k:v for k,v in self.original_training.items() if k[1]=="train"}
        self.check("all five prepared TRAIN containers equal original 320 archive rows",
                   self.prepared_training,archive_train)
        need(self.registry is not None,"registry retained")
        self.check("registry source occurrence claim",self.registry["source_world_occurrences"],1680)
        self.check("registry unique count claim",self.registry["unique_schedule_count"],
                   len(set(self.by_cohort["history_registry"])))
        old=set(self.by_cohort["history_registry"])|set(self.by_cohort["old_compile_test"])
        self.check("old registry plus ten compile blocks unique",len(old),1936)
        followup=set(self.by_cohort["prior_followup"])
        self.check("prior followup has480 unique",len(followup),480)
        self.check("prior followup excludes declared prior registry",len(old&followup),0)
        self.check("old plus followup unique",len(old|followup),2416)
        later=set(self.by_cohort["later_valueedit"])
        self.check("later valueedit has480 unique",len(later),480)
        self.check("later valueedit excludes its declared prior history",len((old|followup)&later),0)
        self.check("old plus followup plus valueedit unique",len(old|followup|later),2896)
        # The confirmation and all later exposed schedules are included even
        # if they duplicate another source. No history duplicate is redrawn.
        sig_rows=[]
        for sig,occurrences in sorted(self.signatures.items()):
            sig_rows.append(dict(signature=sig,sha256=hashlib.sha256(sig.encode()).hexdigest(),
                                 occurrences=occurrences,occurrence_count=len(occurrences)))
        occurrences=b"".join(canonical(x)+b"\n" for x in self.records)
        signatures=b"".join(canonical(x)+b"\n" for x in sig_rows)
        hashes=canonical(sorted(self.hash_to_signature))+b"\n"
        need(len(occurrences)+len(signatures)+len(hashes)<=LIMITS["catalogue_bytes"],
             "catalogue aggregate output cap")
        outputs={
            "OCCURRENCES.jsonl":write_new(root/"catalogue/OCCURRENCES.jsonl",occurrences),
            "SIGNATURES.jsonl":write_new(root/"catalogue/SIGNATURES.jsonl",signatures),
            "SIGNATURE_HASHES.json":write_new(root/"catalogue/SIGNATURE_HASHES.json",hashes)}
        duplicate_groups=sum(len(xs)>1 for xs in self.signatures.values())
        registry_omissions=self.registry.get("not_covered")
        proof=dict(schema="complete-bound-history-catalogue-v1",
             original_occurrences=len(self.records),unique_physical_signatures=len(self.signatures),
             duplicate_occurrences=len(self.records)-len(self.signatures),
             duplicate_signature_groups=duplicate_groups,cohort_counts=counts,
             source_record_counts=self.source_counts,outputs=outputs,
             exact_signature_semantics="Original JSON serialization; omit only id,packets,packet_sha256.",
             crosschecks=self.crosschecks,
             registry_historical_not_covered_statement=registry_omissions,
             current_recovery_additions=["400 original confirmation public members",
                  "20 later value_edit containers/480 original records",
                  "all16 early schedules, not only2 scored worlds","two already exposed32-world cohorts"],
             full_physical_signatures_preserve_all_original_numeric_representations=True,
             coverage_scope=self.pins["scope"],arbitrary_external_history_coverage=False,
             new_worlds_generated=0,entropy_draws=0,model_calls=0,DP_calls=0,
             checkpoint_deserializations=0,NPZ_decodes=0,fresh_holdout_authorized=False)
        put(root/"CATALOGUE_CERTIFICATE.json",proof)
        return proof

def build_catalogue(pins,objects,archive_publics,current32_path,root,budget):
    original=checked_file(objects["signature_source"],
              next(s for s in pins["sources"] if s["id"]=="signature_source"),2*1024**2)
    signature_proof=verify_signature_source(original)
    put(root/"SIGNATURE_SOURCE_AUDIT.json",signature_proof)
    result=Catalogue(pins,budget)
    for archive in pins["archives"]: result.add_archive(archive,archive_publics[archive["id"]])
    for spec in pins["containers"]: result.add_container(spec,objects[spec["source_id"]])
    spec=dict(source_id="current32_FRESH_SCHEDULES",format="wrapped_public_list",
              compression="none",expected_count=32,cohort="current_exposed_new32",
              fit=53,split=None,domain=None,json_expansion_cap_bytes=2097152)
    result.add_container(spec,current32_path)
    return result.finish(root)
