# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the archived observations without native execution, tools or a solver."""
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from corpus import HERE,pin,need

RUNS = ("251c77eac027c4a18ce12afa721b975bb88babf688dc705b875417a23bd19eeb",
        "2ac64b1e5fcd78ec335a72d298f007c2c5a6cadc79f190642433dbb05a20cf8f")


if __name__=="__main__":
    pin(HERE/"fixed.json","c31622ee59d8e1084858903c71adcc673783b2d02b51f94413e46ef62d15c51f")
    all_inputs = set()
    for i,folder in enumerate(("main","pair")):
        root = HERE/folder
        receipt = json.loads(pin(root/"runs.json",RUNS[i]))
        for p in root.glob("*.forward.rows"):
            for line in pin(p,receipt[p.name]["rows"]).decode().splitlines():
                mix = int(line.split()[5])
                need(mix not in all_inputs,"repeated generated array")
                all_inputs.add(mix)
        env = dict(os.environ,HIA_PAIR_FOLLOW=str(i))
        subprocess.run([sys.executable,"-IB",HERE/"score.py",root],check=True,env=env)
    need(len(all_inputs)==42,"array count")
    print("reproduction passed for 42 generated input arrays")
