import hashlib,pathlib,runpy,sys
p=pathlib.Path("/home/qian-qi/wsp_fixed66_rog_direct_20261215_5177_v1/tools/run_science_owner.py")
r=p.read_bytes()
if len(r)!=4965 or hashlib.sha256(r).hexdigest()!="5f02efac394ac28b8ea6d7b2f70dbeb9069e7b5214a03c9e1b726ce8fb4ea990":raise RuntimeError("fixed entry identity")
if len(sys.argv)!=2 or len(sys.argv[1])!=64 or set(sys.argv[1])-set("0123456789abcdef"):raise RuntimeError("single qualification authority hash")
sys.argv=[str(p),"--qualification-acceptance-sha256",sys.argv[1]]
runpy.run_path(str(p),run_name="__main__")
