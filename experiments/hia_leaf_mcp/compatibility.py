"""Offline adapter-level regression against all previous leaf-plan receipts."""

from collections import Counter
import gzip
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server  # noqa: E402

assert (
    __debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
)
ARCHIVE = "8aee62a3f6198c5b2595bfc43fe78cc09a42ef696e80ee0e12c83ed104b448a2"


def run(roots):
    lock, verify = server.source_checker(roots)
    engine = server.load(roots, lock)
    rows = json.loads(
        gzip.decompress(server.trusted_bytes(HERE / "compat.json.gz", ARCHIVE))
    )
    assert len(rows) == 53
    receipts = []
    cores = set()
    counts = Counter()
    active = True
    sys.addaudithook(lambda event, args: server.audit(event, args) if active else None)
    for source, plan, expected in rows:
        response = server.answer(
            dict(action="check", source=source, plan=plan), *engine
        )
        assert response["ok"] and response["executed"] is False
        result = response["result"]
        assert set(result) == {
            "receipt",
            "instructions",
            "direct",
            "consumer_only",
            "unanchored_core_paths",
        }
        receipt = result["receipt"]
        assert server.digest(server.wire(receipt)) == expected
        receipts.append(expected)
        cores.add(receipt["core_sha256"])
        counts["text_bytes"] += receipt["text_bytes"]
        for key in ("instructions", "direct", "consumer_only"):
            counts[key] += result[key]
    active = False
    verify()
    return dict(
        original_leaf_head=lock["leaf"]["prior_head"],
        hepta=lock["source"]["head"],
        receipt_chain_sha256=server.digest(server.wire(receipts)),
        matched_receipts=len(receipts),
        distinct_core=len(cores),
        counts=dict(counts),
        stdio=False,
        executed=False,
        published=False,
    )


if __name__ == "__main__":
    print(json.dumps(run(tuple(map(Path, sys.argv[1:]))), sort_keys=True, indent=2))
