"""Recover pinned inputs from an authorized hepta-private-ci Git object store.

Usage: python materialize_sources.py /path/to/hepta-private-ci
Only git-show reads are performed; no checkout, reset, network policy change,
or credentials handling. Recovered weights are private research inputs.
"""
from pathlib import Path
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent / "fit53_historical" / "value_edit"

def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    repo = Path(sys.argv[1]).resolve()
    protocol = json.loads((HERE / "PROTOCOL_FROZEN.json").read_text())
    files = list(protocol["source_sha256"])
    files += [f"inputs/fit_53_{arm}.json.gz" for arm in ("A", "C", "M")]
    files += ["inputs/fit_53_TRAIN_PUBLICS.json.gz"]
    files += [f"inputs/history/fit_53_{split}_WORLDS.json.gz" for split in ("iid", "ood")]
    for relative in files:
        target = ROOT / relative
        if target.exists():
            continue
        identity = protocol["source_commit"] + ":" + protocol["source_prefix"] + relative
        data = subprocess.run(["git", "-C", str(repo), "show", identity], check=True,
                              capture_output=True, timeout=120).stdout
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
        print(relative, len(data))

if __name__ == "__main__":
    main()
