import hashlib,pathlib,runpy,sys
p=pathlib.Path("/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/tools/qualify_abi3.py")
r=p.read_bytes()
if len(r)!=7173 or hashlib.sha256(r).hexdigest()!="2dd99c028553fe740cff8cfa35185cecbef73b87c5aae6507dcdf07f4f329b61":raise RuntimeError("fixed entry identity")
sys.argv=[str(p),"--source-dir","/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/source_v4","--image","/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/originals/native/q32_branch_dag.so","--out","/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/run/rog_abi3_attempt_v1"]
runpy.run_path(str(p),run_name="__main__")
