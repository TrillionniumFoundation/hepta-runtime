from pathlib import Path
import hashlib,json
P=Path("/tmp/wsp601614-fixed-rows-real319-composition-preparation-20261221-v1")
p=json.loads((P/"PROTOCOL_FROZEN.json").read_bytes())
def enc(v):return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def save(n,v):
 b=enc(v)
 with (P/n).open("xb") as f:f.write(b)
 (P/n).chmod(0o600)
 assert (P/n).read_bytes()==b
scope={k:p[k] for k in ("schema","key","source_call_caps","expected_counts","worker_file_limits",
 "worker_output_cap","terminal_reserve_bytes","entire_output_cap","first_four_commitments","fifth_commitment",
 "resources","scope","parent_scope")}
scope.update(actual_protocol_sha256=sha((P/"PROTOCOL_FROZEN.json").read_bytes()),
 complete_private_protocol_in_Library="libfile_fde3_f-0d041d0b4760819191f58f18989f41ab_8da960a3c0b48191a74898256d846263",
 input_files=len(p["inputs"]),input_bytes=sum(v["bytes"] for v in p["inputs"]),
 new_scientific_dispatches=0,full_private_path_map_omitted_from_this_public_scope=True)
save("PROTOCOL_SCOPE_PUBLIC.json",scope)
readme="""# Real319 fixed-row constructor / saved native evidence composition

SOURCE_ONLY and execution preparation. No new scientific child or target has been launched.

The frozen request permits one new retained row-constructor ELF call over the original319 states.
It then compares every output/cache byte and joins already completed18117 inverse and9093 H26 records.
No old native call, reference, compiler, Actor, DP, training or failure-injection experiment is repeated.
Midpoint-to-N generation and global aggregation remain host components.

The original563a Q147 and savedH48 produce Q1..3 through the original software RN64 sequence.
Fixed actions0/4/5 retain originale6 same-call FORWARD50 words. The originalActor profile does not claim
global DAZ/FTZ qualification; the new native fenv gate is independently bound.

See EXECUTION_METHOD_ZH.md, FINAL_READY.json, exact REQUEST_FROZEN.json, and the full source.
PROTOCOL_SCOPE_PUBLIC.json is a labelled public scope view; the full exact frozen protocol and all138
inputs, including platform bytes, are in the private161-member preparation Library archive.
The archive was fully byte/CRC/SHA reviewed before save. Real Library success and actual xattrs underpin
PREPARATION_LIBRARY_RETENTION.json; no success marker was invented.

Two preparation-only archive path lookups failed before target import/child creation. Their complete
errors and source versions remain in the preparation Library. Runtime source/protocol/request were
not changed by those metadata fixes. Earlier36 qualification failure/success history remains preserved.

Only the parent root may dispatch the frozen request after full review. This publication is not
evidence that the new target or the composed planner has passed. No liveMCP or production eligibility.
"""
with (P/"README_EXECUTION_PREPARATION.md").open("xb") as f:f.write(readme.encode())
(P/"README_EXECUTION_PREPARATION.md").chmod(0o600)
names=[x.name for x in sorted(P.glob("*.py")) if x.name not in ("package_preparation.py",)]
names += ["README_EXECUTION_PREPARATION.md","EXECUTION_METHOD_ZH.md","FINAL_READY.json",
 "REQUEST_FROZEN.json","PROTOCOL_SCOPE_PUBLIC.json","PREPARATION_LIBRARY_RETENTION.json",
 "PREPARATION_ARCHIVE_BYTE_REVIEW.json","NEW_SOURCE_AND_REUSE_BINDING.json",
 "QUALIFIED_LAUNCHER_TO_REAL319.diff","PACKAGE_METADATA_V1_FAILURE_ORIGINAL.json",
 "PACKAGE_METADATA_V2_FAILURE_ORIGINAL.json"]
names=sorted(set(names))
files=[{"path":n,"bytes":len((P/n).read_bytes()),"sha256":sha((P/n).read_bytes())} for n in names]
save("PUBLIC_WHITELIST.json",{"schema":"hepta.explicit-public-source-whitelist.v1",
 "state":"SOURCE_ONLY_NO_NEW_SCIENCE_DISPATCHED","repository":"TrillionniumFoundation/hepta-runtime",
 "branch":"research/wsp-cohort-handoff-20261217-77ebb",
 "prefix":"experiments/weight/hia_fixed_rows_real319_byte_composition_source_20261221_v1/execution_preparation_v1",
 "files":files,"raw_private_model_or_STATE_or_signed_transfer_URL_included":False})
print(json.dumps({"files":len(files)+1,"public_utf8_bytes":sum(x["bytes"] for x in files)+len((P/"PUBLIC_WHITELIST.json").read_bytes())}))

