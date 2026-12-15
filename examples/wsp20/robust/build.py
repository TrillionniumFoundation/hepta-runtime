"""Verify and emit one ELF with one HIA Core v8 Bellman entry."""
from pathlib import Path
from hashlib import sha256
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
NAMES = ('w20_thin',)
SOURCE = 'cba55bb41e57dcd338ec832988083a5bf23a1e3ff05df8dbbb5fa74ebe6779de'
OBJECT = 'd25f2388f1c3d6e02a0c596add88acc78bab099485a54eb3f19d0193beb06251'
MACHINE = '3db5e4ba83ab0f33b5b667bafd773859cbc77118f8d354e7294c3bb2d716993a'


def build(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    src = (ROOT / "w20_thin.hepta").read_bytes()
    if sha256(src).hexdigest() != SOURCE:
        raise ValueError("unexpected source")
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        out = Path(tmp) / "thin.o"
        meta = build_program_machine(assemble_program(src), out, kind="object",
                                     foreign_buffer_exports=tuple((n, 1 << 20) for n in NAMES))
        if (not meta["claims"]["direct_machine_code"] or meta["claims"]["fallback_used"]
                or meta["artifact_sha256"] != OBJECT or meta["machine_text_sha256"] != MACHINE
                or sha256(out.read_bytes()).hexdigest() != OBJECT):
            raise RuntimeError("HIA emission mismatch")
        out.replace(target / "thin.o")
    print("HIA machine text", MACHINE)


if __name__ == "__main__":
    build(sys.argv[1])
