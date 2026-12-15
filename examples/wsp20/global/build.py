"""Verify and emit one ELF with four HIA Core v8 borrowed-buffer entries."""
from pathlib import Path
from hashlib import sha256
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
NAMES = ('w20_pick', 'w20_feedback', 'w20_swap', 'w20_ndu')
SOURCE = '15c3eda8c6f6924a8cd38347d372d75f1b075ebbb7f09ae118233c1e61ca62d6'
OBJECT = 'f95311d510e2fd449b3564e82161644c48ad646e291b173ee5605de5d689c9dd'
MACHINE = '0f4e40c89ab40d1f7036b67619ac7a004700d22c62471c55f8ca2c7a09f29672'


def build(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    src = (ROOT / "w20_global.hepta").read_bytes()
    if sha256(src).hexdigest() != SOURCE:
        raise ValueError("unexpected source")
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        out = Path(tmp) / "global.o"
        meta = build_program_machine(assemble_program(src), out, kind="object",
                                     foreign_buffer_exports=tuple((n, 1 << 20) for n in NAMES))
        if (not meta["claims"]["direct_machine_code"] or meta["claims"]["fallback_used"]
                or meta["artifact_sha256"] != OBJECT or meta["machine_text_sha256"] != MACHINE
                or sha256(out.read_bytes()).hexdigest() != OBJECT):
            raise RuntimeError("HIA emission mismatch")
        out.replace(target / "global.o")
    print("HIA machine text", MACHINE)


if __name__ == "__main__":
    build(sys.argv[1])
