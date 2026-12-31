# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a separately measured harness, retaining the existing compiled kernels and checks."""
from pathlib import Path
import hashlib
import runpy
import sys

BASE = Path(__file__).resolve().parent.parent/"hia_simd_blocks"


def require(ok):
    if not ok:
        raise ValueError("experiment mismatch")


def stamp(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def setup():
    require(stamp(BASE/"run.py") == "fb9b38680fb9e3761c1c92ccf29d060d85070f3ff87dad30acf9b9a347cda7de")
    code = runpy.run_path(str(BASE/"run.py"))
    prior, change = code["harness"], code["change"]

    def harness(src):
        s = prior(src)
        for a, b in [
            ("void measure(int job,", "u draws[71];\nvoid measure(int job,"),
            ("  const u seed=0x8b5ad4cfu", "  const u seed=group>=0?draws[1+10*group+2*id+mode]:0x8b5ad4cfu"),
            ("  for (int r=0;r<5;r++) for (int pass=0;pass<2;pass++)", "  for (int r=0;r<5;r++)"),
            ("const u count=((job+group+1+r+pass)&1)?64:1;", "const u count=64;"),
            ("Random schedule{0xd27a8b45u};",
             "if (std::fread(draws,4,71,stdin)!=71 || std::getchar()!=EOF) return 3;\n"
             "  for (u word:draws) if(!word) return 4;\n"
             "  Random schedule{draws[0]};"),
            ("std::array<int,90> jobs{};\n  for (int i=0;i<90;i++) jobs[i]=i;",
             "std::array<int,40> jobs{};\n  int next=0;\n"
             "  for (int i=0;i<10;i++) for(int j:{0,4,5,8}) jobs[next++]=9*i+j;"),
            ("jobs.data(),90", "jobs.data(),40"),
            ("constexpr int groups=14;", "constexpr int groups=7;")
        ]:
            s = change(s, a, b)
        return s

    code["build"].__globals__["harness"] = harness
    return code


if __name__ == "__main__":
    if len(sys.argv) != 1 or not __debug__:
        raise SystemExit("prepare.py needs assertions and a new staging directory")
    setup()["build"]()
