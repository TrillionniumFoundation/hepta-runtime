"""Verify and emit one ELF with five HIA Core v8 borrowed-buffer entries."""
from pathlib import Path
from hashlib import sha256
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
NAMES = ("w20_grid", "w20_store", "w20_path", "w20_settle", "w20_select")
SOURCE = "9badbfe64acb6f143fc111a99c2091810d7662c08c3f2b75f83186b2368d60d8"
OBJECT = "017d08f8bb02de832c3ca9ab079008f21b592f4cd8e9fb3fe00b97ac8d62f98f"
MACHINE = "9fd49536839a575e82bc30f108d69bb34f1f0d7d75c631692f12e677f473a788"


def build(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    src = (ROOT / "w20_solve.hepta").read_bytes()
    if sha256(src).hexdigest() != SOURCE:
        raise ValueError("unexpected source")
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        out = Path(tmp) / "solve.o"
        meta = build_program_machine(assemble_program(src), out, kind="object",
                                     foreign_buffer_exports=tuple((n, 1 << 20) for n in NAMES))
        if (not meta["claims"]["direct_machine_code"] or meta["claims"]["fallback_used"]
                or meta["artifact_sha256"] != OBJECT or meta["machine_text_sha256"] != MACHINE
                or sha256(out.read_bytes()).hexdigest() != OBJECT):
            raise RuntimeError("HIA emission mismatch")
        out.replace(target / "solve.o")
    print("HIA machine text", MACHINE)


if __name__ == "__main__":
    build(sys.argv[1])
