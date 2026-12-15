import hashlib,json,os,resource,signal,sys
from pathlib import Path
resource.setrlimit(resource.RLIMIT_AS,(536870912,536870912))
resource.setrlimit(resource.RLIMIT_CPU,(20,20))
if hasattr(os,"sched_setaffinity"): os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
signal.alarm(25)
p=Path("/home/qian-qi/wsp_colab_fixed66_folded_install_carrier_20261215_5177_v2.json")
assert not p.is_symlink()
b=p.read_bytes()
assert len(b)==106124 and hashlib.sha256(b).hexdigest()=="768b81f11050e69fb4ab67287908edc8533359f10684f998b0d66ac0186d6e47"
c=json.loads(b)
s=c["installer"]["content"]
assert len(s.encode())==14929 and hashlib.sha256(s.encode()).hexdigest()=="5155b4e07c826a4d581aaadeafdb5cdde45419a9ca2eca051ae1ab3e1de9cabc"
n={"__name__":"fixed66_folded_installer","__file__":"<frozen-fixed66-folded-installer>"}
exec(compile(s,n["__file__"],"exec"),n)
raise SystemExit(n["main"](["--mode","stage","--manifest","-","--manifest-sha256","0de646ad38debd31615c7e93b8c59ad41a29a475759205c831c0654431572cdf","--source-package",str(p),"--expected-map-version","66306:35591253:7725:1797331954008816648:1797331954011816640"]))
