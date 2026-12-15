"""Verify and emit one ELF with one HIA Core v8 reachability entry."""
from pathlib import Path
from hashlib import sha256
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
NAMES = ('w20_reach',)
SOURCE = '9882cbdcba5de9277bd02d88f6f22b52fba29d82067f07d394c61d5af7960569'
OBJECT = '4c379ce90ec241292457ddfab57e45af69d5fc5bc433b715dce127b579aab130'
MACHINE = 'a4c3cf9cfed20360e15250a166be03b640a37f2fd650d30718571a450f6689b2'


def build(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    src = (ROOT / "w20_reach.hepta").read_bytes()
    if sha256(src).hexdigest() != SOURCE:
        raise ValueError("unexpected source")
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        out = Path(tmp) / "reach.o"
        meta = build_program_machine(assemble_program(src), out, kind="object",
                                     foreign_buffer_exports=tuple((n, 1 << 20) for n in NAMES))
        if (not meta["claims"]["direct_machine_code"] or meta["claims"]["fallback_used"]
                or meta["artifact_sha256"] != OBJECT or meta["machine_text_sha256"] != MACHINE
                or sha256(out.read_bytes()).hexdigest() != OBJECT):
            raise RuntimeError("HIA emission mismatch")
        out.replace(target / "reach.o")
    print("HIA machine text", MACHINE)


if __name__ == "__main__":
    build(sys.argv[1])
