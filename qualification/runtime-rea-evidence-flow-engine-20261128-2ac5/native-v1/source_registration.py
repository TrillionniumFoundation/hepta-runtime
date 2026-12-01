from pathlib import Path
import hashlib,json,os,stat,sys
R=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5");S=R/"source-public-file3";Q=R/"rea-mechanical-source-proof-v1"
Q.mkdir(mode=0o700);os.umask(0o022);d=json.loads(sys.argv[1])
def sha(b):return hashlib.sha256(b).hexdigest()
targets={"native/rea_evidence_flow_engine_abi.md":("d80ff642d5a3bc74e2553428d840628d87e6e883aa4ee758d19b4bc0729e0fab",d["abi"]),"scripts/readback_rea_evidence_flow_engine.py":("0bef4c640eb734da708762165631e1fcc3015995c58518fa99d47e5dd291099c",d["reader"])}
rows=[]
for n,(expected,new)in targets.items():
 p=S/n;b=p.read_bytes();assert sha(b)==expected,(n,sha(b))
 out=Q/"source-before"/n;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(b);out.chmod(stat.S_IMODE(p.stat().st_mode))
 rows.append({"path":n,"before_sha256":sha(b),"after_sha256":sha(new.encode())})
for n,unused in targets.items():
 p=S/n;p.write_text(targets[n][1])
(Q/"source-relation.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
(Q/"mechanical-reader-profile-original-driver.py").write_text(d["profile"])
(Q/"mandatory-original-pty-status.json").write_text(json.dumps(d["readback_status"],sort_keys=True,indent=2)+"\n")
(Q/"reused-general-cas-driver.py").write_text(d["root_cas_driver"])
(Q/"verify_complete_originals.py").write_text(d["verifier"])
for p in Q.rglob("*"):
 if p.is_file():p.chmod(0o644)
print(json.dumps({"state":"PASS","source_updates":rows,"profile_bytes":len(d["profile"]),"verifier_sha256":sha(d["verifier"].encode())}),flush=True)
