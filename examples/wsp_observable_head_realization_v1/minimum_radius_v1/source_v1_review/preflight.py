from pathlib import Path
import hashlib,json,os,time
ROOT=Path("/dev/shm/wsp_5177_q147_minradius_v1");SRC=ROOT/"source_v1"
EXPECTED={"run_minradius.py":{"bytes":6832,"sha256":"a78584265a2753eef28908b918849a620d6e55967bd8fb931316e40cf8a0dad3"},"cached_problem.py":{"bytes":4925,"sha256":"26083e470a40d995113d3026ba68cae0ad9782608772251ce05dde077e7a7a09"},"minimum_radius_lp.py":{"bytes":2309,"sha256":"cd6ccc01d9b10ba9e468397e5b4d7be188a649e0af4b60be62f9cf9f3022fc10"},"radius_certificate.py":{"bytes":4697,"sha256":"85e4c0079fc16302500115fae707b01f784a9abd35727cf1db9e2cf343579c4b"},"parameter_words.py":{"bytes":3430,"sha256":"2f23ac32809f29f8142498fb6556142f7dddc62096e4c0b7c58858343e06e2f2"},"execution_profile.py":{"bytes":1583,"sha256":"21acd17e5a4ab3cc9e1b6479b874d55d9a7b9df2abe48dc5efa0526a30f6ef7e"},"capture_io.py":{"bytes":8466,"sha256":"4614dabd0ad5ca420caa019ff20f15b40b4497a42dcffb7e2ad3f1921b7102d1"},"highs_adapter_v2.py":{"bytes":8457,"sha256":"3af8946a2edeb3c091f44ddd09d3467d658f385e407671bc2efc7e17cacd8d6b"},"PLAN.json":{"bytes":2189,"sha256":"d9996a0f5bcf071d40a7d64c57f03421f38b599f8d8b027262962f17687e9d47"},"INPUT_PINS.json":{"bytes":13490,"sha256":"b8c356ca97c4e03ca430dbefcefd8a52c23d35a39ee86d8bd88e9dfa4d2d9760"},"EXECUTION_PROFILE.json":{"bytes":2334,"sha256":"f984b530b2bf3e46b3605c9a0ed916fa3ba29b81b7dd034b6c80bae1834e9fde"},"MATH.zh-CN.md":{"bytes":4427,"sha256":"9a5a95e2b736e697c15f9b16ed665b1e1f64348e180f50aef406b9522894d2f6"},"FUTURE_PHYSICAL_AMENDMENT.md":{"bytes":574,"sha256":"96b5975ddd3ffeb5e8a677b5e27aa3029c8ad4abce32f853f4fb6b6afb5aab37"},"SOURCE_PROVENANCE.json":{"bytes":1254,"sha256":"542f4135c012b6653c5efe88e79cd67fd3778520b89f9fa0b06084a0371f0a6f"},"README.md":{"bytes":1404,"sha256":"1c910f40e3a3ce484c7d04fd34061910bd88dd90be4835a402776e06444cebc0"},"STATIC_SOURCE_CHECK_SOURCE.py":{"bytes":1216,"sha256":"8a939ab77cff01be98e82dbb433bb6d391ac7d3337155e49f40ed9f08124cd87"},"STATIC_SOURCE_CHECK.json":{"bytes":2634,"sha256":"fa16adeefee59b2ff857ea92262bfb884b6d8f2437a6faa57ea11eb01944ff62"},"PREPARATION_STATUS.json":{"bytes":496,"sha256":"011623d67d3ee520edb7b01dc22e5a4e103394d5962a3cb90c8e92c62be1a317"},"SOURCE_SEAL.json":{"bytes":2613,"sha256":"a4554db6dad0181f25611f159dda37c0368540d73a57dc1101388a9e27663591"},"REQUEST_TEMPLATE.json":{"bytes":2306,"sha256":"cacee8265802db8693bebb4aaa8cd0d5d5d10f085d628e800a321afdc98b4760"},"PUBLICATION_MANIFEST.json":{"bytes":3009,"sha256":"c5ee529b724fb10e4ce64e26a1f2832554cc3c4fff35dfe21b4794b186ad1bf4"}}
def rec(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
t=time.monotonic()
assert {p.name for p in SRC.iterdir()}==set(EXPECTED)
for name,pin in EXPECTED.items():assert rec((SRC/name).read_bytes())==pin,name
plan=json.loads((SRC/"PLAN.json").read_bytes());pins=json.loads((SRC/"INPUT_PINS.json").read_bytes())
assert not Path(plan["paths"]["output"]).exists()
old=Path(plan["paths"]["old_LP_output"])
for name,pin in pins["old_LP_files"].items():assert rec((old/name).read_bytes())==pin,name
assert rec(Path(plan["paths"]["parent_gzip"]).read_bytes())==pins["parent_gzip"]
cache=Path(plan["paths"]["capture_root"]);cb=pins["capture_binding"]
for name in ("RESULTS.json","OUTPUT_MANIFEST.json"):assert rec((cache/name).read_bytes())==cb[name]
for name,pin in cb["files"].items():assert (cache/name).stat().st_size==pin["bytes"]
control=ROOT/"control";control.mkdir(exist_ok=False)
req=json.loads((SRC/"REQUEST_TEMPLATE.json").read_bytes())
req.update(status="MATERIALIZED_FIRST_LOCAL_DISPATCH_PENDING",source_directory=str(SRC),
 source_seal=EXPECTED["SOURCE_SEAL.json"],output_directory=plan["paths"]["output"],
 outer_hard_deadline_seconds=180)
raw=(json.dumps(req,sort_keys=True,indent=2)+"\n").encode()
(control/"ACTUAL_REQUEST.json").write_bytes(raw)
report={"schema":"root-minradius-source-identity-review-v1","status":"PASS","source_files":len(EXPECTED),
 "request":rec(raw),"source_seal":EXPECTED["SOURCE_SEAL.json"],"elapsed_seconds":time.monotonic()-t,
 "root_AST_reexecutions":0,"previous_agent_AST_review":"8 scientific modules passed; final main zero-count amendment AST passed",
 "source_module_imports":0,"array_decodes":0,"LP":0,"model":0,"DP":0,
 "profile":"same frozen local profile; owner and runner independently verify numeric ELF identities",
 "old_exact_rows":"only byte SHA rechecked; parent readout not recomputed"}
(control/"SOURCE_STATIC_CHECK.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps({"request":req,"static_check":report},sort_keys=True))
