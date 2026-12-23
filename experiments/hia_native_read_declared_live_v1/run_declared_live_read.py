"""One original 150/3 process owner for a pinned declared live plan."""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
import time
sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
CANONICAL = HERE.parent / "hia_native_read_core826_live_v1"
sys.path.insert(0, str(CANONICAL))
sys.path.insert(0, str(HERE))
import run_owned_live_read as original
import live_read_protocol as p
import declared_live_qualification as live
import declared_live_selection as selection

def run(args):
    p.require(Path(original.__file__).absolute() == CANONICAL / "run_owned_live_read.py",
              "shared live process owner origin differs")
    return original.run_selected(args, live.driver_paths(), HERE / "declared_live_qualification.py",
        selection.SCOPE, "hepta.native-read-declared-live-owner.v1",
        "hepta.native-read-declared-live-qualification.v1", live.validate_plan)

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("plan", "plan-sha256", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--plan-bytes", required=True, type=int)
    args = parser.parse_args()
    print(p.wire(run(args), True).decode(), end="")

if __name__ == "__main__":
    main()
