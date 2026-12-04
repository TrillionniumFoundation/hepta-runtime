"""Read exactly the two retained native-control packets; execute no product."""
from pathlib import Path
import hashlib
import json
import struct
import sys

SOURCE = Path(sys.argv[1])
REPORT = Path(sys.argv[2])
OUTPUT = Path(sys.argv[3])
PINS = {
    "native-control-1.stdin": (310, "b35dd2c7134650396a165bf9ea9c386ccf7cfc9c081a7f83459f308296b931f0"),
    "native-control-2.stdin": (508989, "169081c308474b233742cadf7c2da255411dba7871880114e2e012675a5031c4"),
}
raw_report = REPORT.read_bytes()
assert (len(raw_report), hashlib.sha256(raw_report).hexdigest()) == (
    918234, "d5a22c3f953710b5a47ff7025ea13719909d4856608f23db07f6663b12f2b8e0")
report = json.loads(raw_report)
original = report["original_native_jobs"]["1a241b0d8ea-17bd6-1.json"]
record = original["record"]
expected = {"job_dir": record["remote_job_dir"], "job_id": record["id"],
            "unit": record["unit"], "request_digest": record["request_digest"]}
assert original["query"] == expected
observations = {}
for name, expected_pin in PINS.items():
    raw = (SOURCE / name).read_bytes()
    assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected_pin
    magic, *words = struct.unpack("<8s9Q", raw[:80])
    cursor = 80
    fields = {}
    for label, size in zip(("job_dir", "job_id", "unit", "request_digest"), words[4:8]):
        fields[label] = raw[cursor:cursor + size].decode("utf8")
        cursor += size
    assert fields == expected
    observation = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                   "magic": magic.decode(), "header_words": words,
                   "query": fields, "same_original_record_query": True}
    if name == "native-control-1.stdin":
        assert magic == b"HIAJOBQ1" and words[:4] == [1, 0, 0, 16384] and words[8] == 63
        assert cursor == len(raw)
    else:
        assert magic == b"HIAJCQ02" and words[0] == 1000000000 and words[3] == 0 and words[8] == 0
        authority_digest, writer_digest = raw[cursor:cursor + 32], raw[cursor + 32:cursor + 64]
        cursor += 64
        authority = raw[cursor:cursor + words[1]]
        cursor += words[1]
        writer = raw[cursor:cursor + words[2]]
        cursor += words[2]
        assert cursor == len(raw)
        roles = {}
        for role, image, binary_digest in (("hia-worker-prepare", authority, authority_digest),
                                            ("hia-job-receipt", writer, writer_digest)):
            pin = {"bytes": len(image), "sha256": hashlib.sha256(image).hexdigest()}
            assert image[:7] == b"\x7fELF\x02\x01\x01" and bytes.fromhex(pin["sha256"]) == binary_digest
            assert pin == report["installed_binding"]["roles"][role]
            assert pin == report["distribution_inputs"][0]["members"][role]
            roles[role] = pin
        observation["complete_original_roles"] = roles
        observation["native_cancel_grace_nanoseconds"] = words[0]
    assert (SOURCE / name).read_bytes() == raw
    observations[name] = observation
assert REPORT.read_bytes() == raw_report
result = {"schema": "hepta.runtime.original-control-packet-readback.v1", "passed": True,
          "original_native_job": record["id"], "observations": observations,
          "product_executions": 0, "ssh_connections": 0, "job_replays": 0,
          "original_request_classification_changed": False,
          "interpretation": "Both exact packets frame the original query and complete installed authorities correctly. "
                            "Packet integrity alone does not explain missing started state or convert cancel 65 into cleanup."}
OUTPUT.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
print(json.dumps({"passed": True, "output_bytes": OUTPUT.stat().st_size,
                  "output_sha256": hashlib.sha256(OUTPUT.read_bytes()).hexdigest(),
                  "product_executions": 0}, sort_keys=True))
