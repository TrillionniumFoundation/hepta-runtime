# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay both historical selection runs. No CPU features or native execution needed."""
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from inputs import pin,require
from choose import PIN

root = Path(__file__).resolve().parent
for follow,phase in enumerate(("evidence","held")):
    d = root/phase
    policy,run = PIN[phase]
    pin(d/"policy.json",policy)
    r = json.loads(pin(d/"runs.json",run))
    build = json.loads(pin(d/"build.json",r["build"]))
    require(build["cpu"]==r["cpu"],"cpu identity")
    env = dict(os.environ,HIA_UNICODE_FOLLOW=str(follow))
    subprocess.run([sys.executable,"-IB",root/"score.py",d],env=env,check=True)
    print(phase,build["versions"],flush=True)
