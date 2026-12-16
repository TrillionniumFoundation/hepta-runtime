"""Fresh in-memory exact mask cache. No disk cache loading or value recurrence.
Dictionary equality uses full mask bytes; SHA256 is an evidence locator only.
Every hit is independently substituted again by the caller before use.
"""
from common import need,canonical,parse,identity

MAX_ENTRIES=1984
MAX_PAYLOAD_BYTES=64*1024*1024
SEMANTICS="original normalized graph/fee/terminal rows; full all-state legal possible-mask vector"

def encode_actions(allowed,n):
    need(type(n) is int and 1<=n<=1024 and len(allowed)==n,"full state mask extent")
    out=bytearray()
    for aa in allowed:
        need(type(aa) in (list,tuple) and aa and
             all(type(a) is int and 0<=a<6 for a in aa) and
             tuple(sorted(set(aa)))==tuple(aa),"ordered unique legal actions")
        out.append(sum(1<<a for a in aa))
    return bytes(out)

class ActionMaskMemo:
    def __init__(self,charge):
        self.charge=charge;self.namespaces={};self.entries={}
        self.payload_bytes=0;self.peak_payload_bytes=0
    def register(self,world,law,n,context):
        need(type(world) is str and type(law) is str and
             (world,law) not in self.namespaces,"new world/law namespace")
        ns=canonical({"world":world,"law":law,"states":n,"context":context,
                      "semantics":SEMANTICS})
        self.namespaces[world,law]=(n,ns)
    def lookup(self,world,law,allowed):
        need((world,law) in self.namespaces,"registered immutable graph namespace")
        n,ns=self.namespaces[world,law]
        self.charge("memo_lookups");self.charge("memo_mask_rows_encoded",n)
        masks=encode_actions(allowed,n);k=(world,law,masks)
        token={"key":k,"namespace_bytes":ns}
        meta={"namespace":identity(ns),"full_mask":identity(masks),
              "key_uses_full_bytes_not_hash_only":True}
        entry=self.entries.get(k)
        if entry is None:
            self.charge("memo_misses");return token,None,dict(meta,hit=False)
        need(entry["namespace_bytes"]==ns and entry["mask_bytes"]==masks,
             "byte-exact graph namespace and full action mask")
        self.charge("memo_hits")
        return token,parse(entry["oracle_bytes"]),dict(meta,hit=True,
            origin=parse(entry["origin_bytes"]),
            oracle_identity=identity(entry["oracle_bytes"]),
            original_counts_not_current_case_counts=True)
    def insert(self,token,oracle,origin):
        k=token["key"];world,law,masks=k
        need(k not in self.entries and self.namespaces[world,law][1]==token["namespace_bytes"],
             "insert a missed exact current namespace only")
        raw=canonical(oracle);ob=canonical(origin);size=len(raw)+len(ob)+len(masks)
        if len(self.entries)>=MAX_ENTRIES or self.payload_bytes+size>MAX_PAYLOAD_BYTES:
            self.charge("memo_capacity_declines")
            return {"stored":False,"reason":"FIXED_CACHE_CAP_NO_EVICTION_OR_EXTRA_DP"}
        self.entries[k]={"namespace_bytes":token["namespace_bytes"],"mask_bytes":masks,
                         "oracle_bytes":raw,"origin_bytes":ob}
        self.payload_bytes+=size;self.peak_payload_bytes=max(self.peak_payload_bytes,self.payload_bytes)
        self.charge("memo_inserts")
        return {"stored":True,"oracle_identity":identity(raw)}
    def report(self):
        return {"entries":len(self.entries),"payload_bytes":self.payload_bytes,
                "peak_payload_bytes":self.peak_payload_bytes,
                "payload_cap_bytes":MAX_PAYLOAD_BYTES,
                "payload_excludes_bounded_Python_object_overhead":True,
                "origin":"fresh_empty_memory_for_this_same-root_run",
                "external_or_original31_cache_entries_loaded":0,
                "hit_value_vectors_reverified_by_nonrecursive_substitution":True,
                "equality":"full mask bytes plus exact registered namespace",
                "witness_conflict_pruning":False}
