"""Build pinned Hepta Core v8 kernels without a fallback backend."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
CORE = ROOT.parents[1] / "crates" / "hepta-weight-neuron" / "hia"
OUT = ROOT / "target"


def build(toolchain):
    sys.path.insert(0, str(Path(toolchain).resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    pins = json.loads((CORE / "manifest.json").read_text())
    local = json.loads((ROOT / "joint.json").read_text())
    if (pins["compiler_commit"] != local["compiler_commit"] or
            pins["target"] != local["target"]):
        raise RuntimeError("different Hepta compiler or target")
    OUT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=OUT) as tmp:
        kernels = [("w17_exchange", CORE, pins["kernels"]["w17_exchange"]),
                   ("w17_choose", CORE, pins["kernels"]["w17_choose"]),
                   ("w19_joint", ROOT, local["kernel"]),
                   ("w19_minimax", ROOT, local["minimax"])]
        for name, parent, spec in kernels:
            src = (parent / (name + ".hepta")).read_bytes()
            obj = Path(tmp) / (name + ".o")
            result = build_program_machine(
                assemble_program(src), obj, kind="object",
                foreign_buffer_exports=((name, 1 << 20),))
            if (result["claims"]["fallback_used"] or
                    not result["claims"]["direct_machine_code"]):
                raise RuntimeError("direct HIA code generation required")
            code = obj.read_bytes()
            actual = dict(source=sha256(src).hexdigest(), object=sha256(code).hexdigest(),
                          machine_text=result["machine_text_sha256"], size=len(code))
            if actual != spec or result["artifact_sha256"] != actual["object"]:
                raise RuntimeError("pinned object mismatch " + name)
            print(name, actual["object"])
        for obj in Path(tmp).glob("*.o"):
            obj.replace(OUT / obj.name)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: compile.py /path/to/pinned/Hepta")
    build(sys.argv[1])
