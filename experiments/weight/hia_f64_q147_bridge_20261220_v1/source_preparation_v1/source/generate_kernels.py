"""Only generate reviewable HIA source. No compiler/reference/native imports."""
from pathlib import Path
import hashlib
import json
from hia_builder import Builder
from generate_head import append_head
from generate_patch import append_patch

def source():
    b = Builder()
    b.lines[0] = "hia-asm.v1 hepta.hia.program.fp64_words_research.v1 q147_f64_bridge_v1"
    append_head(b)
    append_patch(b)
    return ("\n".join(b.lines) + "\n").encode("ascii"), b.serial

def main():
    raw, ssa = source()
    path = Path(__file__).with_name("q147_f64_bridge.hepta")
    with path.open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"source_bytes": len(raw), "source_sha256": hashlib.sha256(raw).hexdigest(),
                      "ssa_values": ssa, "source_emissions": 1, "compiler_invocations": 0,
                      "reference_invocations": 0, "native_invocations": 0, "model_calls": 0}))
if __name__ == "__main__":
    main()
