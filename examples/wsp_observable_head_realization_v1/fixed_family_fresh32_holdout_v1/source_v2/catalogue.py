"""Read only the already completed physical-signature catalogue."""
import hashlib,json
from common import need,read,parse,canonical,identity
def signature(public):
    return json.dumps({k:v for k,v in public.items() if k not in ("id","packets","packet_sha256")},
                      sort_keys=True,separators=(",",":"),allow_nan=False)
def load_catalogue(paths,pins,cost):
    need(set(paths)==set(pins["files"]),"exact existing catalogue role set")
    raw={k:read(paths[k],p,4*1024*1024) for k,p in pins["files"].items()}
    cost["catalogue_original_file_reads"]=len(raw)
    result=parse(raw["RESULTS"]);certificate=parse(raw["CERTIFICATE"])
    need(result["status"]=="COMPLETE_BOUND_HISTORY_CATALOGUE" and
         result["source_union_complete"] is True and
         result["arbitrary_external_history_coverage"] is False,"original catalogue scope")
    need(result["unique_physical_signatures"]==certificate["unique_physical_signatures"]==3376 and
         result["original_public_occurrences"]==certificate["original_occurrences"]==4160 and
         result["duplicate_occurrences"]==certificate["duplicate_occurrences"]==784,"exact original counts")
    need(certificate["outputs"]["SIGNATURES.jsonl"]==identity(raw["SIGNATURES"]),
         "original full-signature certificate")
    rows=raw["SIGNATURES"].splitlines()
    need(len(rows)==3376,"full signature record count")
    seen=set();known=[];count=0;previous=None;all_occurrences=set()
    for line in rows:
        need(0<len(line)<=16384,"bounded original signature record")
        row=parse(line);sig=row["signature"];decoded=parse(sig.encode())
        need(type(decoded) is dict and signature(decoded)==sig,"same exact original physical signature")
        digest=hashlib.sha256(sig.encode()).hexdigest()
        need(digest==row["sha256"] and sig not in seen and (previous is None or previous<sig),
             "original ordered unique signature words")
        ids=row["occurrences"]
        need(type(ids) is list and len(ids)==row["occurrence_count"]>0 and
             len(set(ids))==len(ids) and all(type(i) is int and 0<=i<4160 and i not in all_occurrences for i in ids),
             "complete source occurrence partition")
        all_occurrences.update(ids);count+=len(ids);seen.add(sig);known.append(decoded);previous=sig
    need(count==4160 and len(all_occurrences)==4160,"all catalogued occurrences, no unknown history claim")
    cost["catalogue_signature_rows"]=3376
    return known,{"original_files":pins["files"],"unique_signatures":3376,"occurrences":4160,
        "scope":pins["scope"],"arbitrary_external_history_coverage":False,
        "known_signature_set_sha256":identity(canonical(sorted(seen)))["sha256"]}
