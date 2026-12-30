# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local, read-only HIA assembler selection. Emits bytes; never links or invokes generated kernels."""
from pathlib import Path
import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from pins import SAMPLE,TOOLS,MODES,require,pinned,digest
from results import select


def calibrated(folder):
    model = next(line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                 if line.startswith("model name"))
    policy = json.loads((folder/"selection.json").read_text())
    raw = (folder/"selection.json").read_bytes()
    observations = json.loads((folder/"measurements.json").read_text())
    require(os.uname().machine=="x86_64" and policy==select(folder,model),"changed training")
    require(observations["C"]["freeze"]==observations["D"]["freeze"]==digest(raw),"freeze")
    return policy["kind"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory",type=Path)
    parser.add_argument("--schedule",choices=("stock","auto",*MODES),default="stock")
    parser.add_argument("--repeat",action="store_true",help="use local training in auto mode")
    args = parser.parse_args()
    data = sys.stdin.buffer.read(1048577)
    if len(data)>1048576:
        return 2
    base = data.replace(b" selfhost_elf\n",b" selfhost\n",1)
    choice = "stock"
    try:
        if args.schedule=="auto":
            if args.repeat and digest(base)==SAMPLE:
                choice = calibrated(args.directory)
        else:
            choice = args.schedule
        pinned(args.directory/choice,TOOLS[choice])
    except (OSError,ValueError,TypeError,KeyError,ArithmeticError,IndexError,StopIteration):
        choice = "stock"
    tool = args.directory/choice
    pinned(tool,TOOLS[choice])
    result = subprocess.run([tool.resolve()],input=data,capture_output=True,timeout=15,
                            env={"LC_ALL":"C","PATH":""})
    sys.stderr.buffer.write(result.stderr)
    sys.stdout.buffer.write(result.stdout)
    return result.returncode


if __name__=="__main__":
    raise SystemExit(main())
