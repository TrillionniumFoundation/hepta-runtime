# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regenerate the plan with the exact raw-source recognizer from hia_effect_wide."""
from pathlib import Path
import sys
from hashlib import sha256

if __name__=="__main__":
    ew,hepta,runtime = (Path(p).resolve(strict=True) for p in sys.argv[1:4])
    if sha256((ew/"author.py").read_bytes()).hexdigest()!="a279d7cec67e9e2e76ef4c8f197bd528bd97d9371d0b2b435b3a298b48f6b9fc":
        raise ValueError("wrong matcher")
    sys.path.insert(0,str(ew))
    import author
    author.HERE = Path(__file__).resolve().parent
    sys.stdout.buffer.write(author.generate(hepta,runtime,{"tile":"wide","keyed":"move"}[sys.argv[4]]))
