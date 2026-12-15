"""Pack the fixed, private R13 inputs. All scoring and search run in the native process."""
from pathlib import Path
from hashlib import sha256
import io
import json
import struct
import subprocess
import sys

import numpy as np

EXE = Path(__file__).resolve().parent / "target" / "wsp20"
SOURCE = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"


def packet(root):
    def load(name, pin):
        data = (root / name).read_bytes()
        if sha256(data).hexdigest() != pin:
            raise ValueError(name)
        if not name.endswith(".npz"):
            return data
        with np.load(io.BytesIO(data), allow_pickle=False) as z:
            return {k: z[k] for k in z.files}

    a = load("native/input/market.npz",
             "94cb77e571be63c74f69ed294b3042740650fc1d5943cb94850ed4e2d6cb14e5")
    s = load("control/sample.npz",
             "d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a")
    source = load("native/input/latest.safetensors", SOURCE)
    np.testing.assert_array_equal(a["ids"], s["Y_ix"])
    np.testing.assert_array_equal(a["pay"], s["Y_pay"])
    out = io.BytesIO()
    out.write(struct.pack("<8sI", b"WSPY020\0", len(a["ids"])))
    out.write(source)
    for v, dtype in [(a["W"], "<f4"), (a["b"], "<f4"), (s["alpha"], "<f8"),
                     (s["beta"], "<f8"), (s["V"], "<f8"), (s["Y_t"], "<i8"),
                     (a["pay"], "<f8")]:
        out.write(np.asarray(v, dtype=dtype).tobytes())
    for i, t, c, h in zip(a["ids"], a["t"], a["cost"], a["H"], strict=True):
        out.write(struct.pack("<iqd", i, t, c))
        out.write(h.astype("<f4").tobytes())
    return out.getvalue()


def run(root):
    data = packet(root)
    pin = sha256(data).hexdigest()
    r = subprocess.run([EXE, pin, SOURCE], input=data, stdout=subprocess.PIPE, check=True)
    result = json.loads(r.stdout)
    if result["packet_sha256"] != pin or result["source_sha256"] != SOURCE:
        raise ValueError("digest mismatch")
    return result


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), indent=2, allow_nan=False))
