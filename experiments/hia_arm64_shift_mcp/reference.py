# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reconstruct the reviewed Apple Silicon assembler image before signing."""
from hashlib import sha256
from pathlib import Path
import sys


def expected(h):
    e = h/"experiments"
    prior = e/"hia_darwin_targets_cold"
    sys.path[:0] = [str(e/"hia_darwin_command_bind"),str(prior),str(e/"hia_arm64_cold_start")]
    import model,bootstrap,seed
    src = (e/"hia_arm64_leaf_shift/shift.hepta.inc").read_bytes()
    code = bootstrap.safe_host_code(seed.encode(seed.parse(src)))
    raw = model.model(model.layout(prior),code)
    return sha256(raw).hexdigest(),len(raw),sha256(code).hexdigest(),len(code)


if __name__=="__main__":
    print(*expected(Path(sys.argv[1]).resolve(strict=True)))
