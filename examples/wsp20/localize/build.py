"""Verify and emit one ELF with two HIA Core v8 localization entries."""
from pathlib import Path
from hashlib import sha256
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
NAMES = ('w20_moment','w20_locate')
SOURCE = '8418a29c6e6d963b4b0cef68277aea077cc2b370499ceab47c0fa99bc547a1bb'
OBJECT = '233088f4d3b1c79975d04ef842e283d5657f9044dabdb16e99aa1532c2a5b04c'
MACHINE = 'c1f66b4e6b51373af1a842df34abc47ed4e2b2d6f2a6cdbcb28f4a4c74ce96e2'


def build(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    src = (ROOT / "w20_locate.hepta").read_bytes()
    if sha256(src).hexdigest() != SOURCE:
        raise ValueError("unexpected source")
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        out = Path(tmp) / "locate.o"
        meta = build_program_machine(assemble_program(src), out, kind="object",
                                     foreign_buffer_exports=tuple((n, 1 << 20) for n in NAMES))
        if (not meta["claims"]["direct_machine_code"] or meta["claims"]["fallback_used"]
                or meta["artifact_sha256"] != OBJECT or meta["machine_text_sha256"] != MACHINE
                or sha256(out.read_bytes()).hexdigest() != OBJECT):
            raise RuntimeError("HIA emission mismatch")
        out.replace(target / "locate.o")
    print("HIA machine text", MACHINE)


if __name__ == "__main__":
    build(sys.argv[1])
