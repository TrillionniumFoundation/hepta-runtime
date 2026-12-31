# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the fixed admission tool and independently reconstruct the binding."""
from hashlib import sha256
from pathlib import Path
import sys

base = Path(sys.argv[1]).resolve() / "experiments/hia_arm64_entry_binding"
for name, stamp in {
    "binding.py": "5c8cc068abd20ec1a177da6b1a1af7a9a49adbfa95c7540e4206e03524468df6",
    "aapcs.py": "2e38bbb39084673165f99efc59dfb25e429cab784f5e8654b4c6d03c37b9641f",
    "runtime_index.py": "d49de86caa94096d0cf1bc8a34ec977126e737b62ea01e40ecae0288987b5dd2",
}.items():
    if sha256((base / name).read_bytes()).hexdigest() != stamp:
        raise ValueError(name)
sys.path.insert(0, str(base))
import binding

src = Path("admit.hia").read_bytes()
obj = Path("admit.o").read_bytes()
binding.need(binding.digest(src) == "933dc94658b8457c112819eb16be64cf870410b61fa7dbaa88e17cf514971c2c", "source")
binding.need(binding.digest(obj) == "8a52460836ace1ce0527571daa16a28910040475c091176b0d460d552d3c4220", "object")
packet, layout, stack = binding.proposal(src, obj, b"hia_admission", "f0", binding.STACK)
binding.need(stack <= binding.STACK, "frame envelope")
for path, data in [("request", packet), ("expected.o", layout)]:
    with open(path, "xb") as f:
        f.write(data)
print(stack)
