"""Narrow limits and authenticate original private copies before one Rust exec."""
import resource
resource.setrlimit(resource.RLIMIT_CPU,(30,35))
resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
resource.setrlimit(resource.RLIMIT_FSIZE,(8<<20,8<<20))
import hashlib
import json
import os
from pathlib import Path
import sys

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
root=Path(sys.argv[1]);expected=sys.argv[2]
praw=(root/'PROTOCOL.original.json').read_bytes()
if hashlib.sha256(praw).hexdigest()!=expected:raise ValueError('owned protocol')
p=json.loads(praw)
for name,key in [('native_incremental_probe','executable'),('INPUT.original.json','input_capsule')]:
 raw=(root/name).read_bytes()
 if pin(raw)!=p[key]:raise ValueError('complete original executable/input')
argv=[str(root/'native_incremental_probe'),str(root/'INPUT.original.json'),str(root/'native')]
os.execve(argv[0],argv,dict(os.environ))
