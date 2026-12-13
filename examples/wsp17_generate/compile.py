"""Verify the four HIA Core programs and emit deterministic Linux x86_64 objects."""
from pathlib import Path
from hashlib import sha256
import argparse
import json
import sys
import tempfile

ROOT = Path(__file__).resolve().parent


def build(toolchain, out):
    sys.path.insert(0, str(toolchain.resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    out.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name in ["w17_exchange", "w17_group", "w17_review", "w17_choose"]:
        source = ROOT if name=="w17_choose" else ROOT.parent / "wsp17"
        src = (source / (name + ".hepta")).read_bytes()
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            obj = Path(tmp) / (name + ".o")
            record = build_program_machine(
                assemble_program(src), obj, kind="object",
                foreign_buffer_exports=((name, 1 << 20),))
            if not record['claims']['direct_machine_code'] or record['claims']['fallback_used']:
                raise RuntimeError('Expected HIA direct emission')
            code = obj.read_bytes()
            if sha256(code).hexdigest() != record['artifact_sha256']:
                raise RuntimeError('Object digest mismatch')
            hashes[name] = dict(source=sha256(src).hexdigest(), object=record['artifact_sha256'],
                                machine_text=record['machine_text_sha256'], size=len(code))
            pin = ROOT / "objects.json"
            if pin.is_file() and json.loads(pin.read_text())[name] != hashes[name]:
                raise RuntimeError('Unexpected source or object for ' + name)
            obj.replace(out / obj.name)
    print(json.dumps(hashes, sort_keys=True, indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("toolchain", type=Path, help="pinned Hepta source checkout")
    ap.add_argument("--out", type=Path, default=ROOT / 'target' / 'hia')
    args = ap.parse_args()
    build(args.toolchain, args.out)
