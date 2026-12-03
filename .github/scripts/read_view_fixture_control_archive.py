# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read all seven bytes-preserved files from one completed source-control run."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = "TrillionniumFoundation/hepta-runtime"
RUN = 47091863204
HEAD = "d3d64282ccb7910ffb09c8f3883df44609fcad22"
ARTIFACT = 15711031472
SIZE = 10606
SHA = "9ae76e1310adc95c5aa0efa2180c11bd4751d243364f9fc673c3e35cda07ec30"
EXPECTED = {"report.json"} | {name + "." + stream for name in
    ("test_hia_native_view_fixture_profile", "test_hia_native_observer_pipeline",
     "test_hia_native_filesystem_hex_profile") for stream in ("stdout", "stderr")}
started = time.monotonic()
deadline = started + 300
def require(value, message):
    if not value:
        raise ValueError(message)
def remaining():
    value = deadline - time.monotonic()
    require(value > 0, "readback 300-second deadline")
    return value
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def request(url, *, authenticated=False):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if authenticated:
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    return urllib.request.Request(url, headers=headers)
base = "https://api.github.com/repos/" + REPO + "/actions/artifacts/" + str(ARTIFACT)
with urllib.request.urlopen(request(base, authenticated=True), timeout=remaining()) as response:
    meta_raw = response.read(65537)
require(len(meta_raw) <= 65536, "metadata bound")
metadata = json.loads(meta_raw)
require(metadata["id"] == ARTIFACT and metadata["size_in_bytes"] == SIZE
        and metadata["digest"] == "sha256:" + SHA
        and metadata["workflow_run"]["id"] == RUN
        and metadata["workflow_run"]["head_sha"] == HEAD
        and metadata["expired"] is False, "actual official artifact identity differs")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
try:
    urllib.request.build_opener(NoRedirect()).open(
        request(base + "/zip", authenticated=True), timeout=remaining())
    raise ValueError("official archive did not redirect")
except urllib.error.HTTPError as error:
    require(error.code == 302, "official archive redirect failed")
    location = error.headers["Location"]
    error.close()
require(urllib.parse.urlsplit(location).scheme == "https", "non-HTTPS archive refused")
with urllib.request.urlopen(request(location), timeout=remaining()) as response:
    archive = response.read(SIZE + 1)
require(len(archive) == SIZE and sha(archive) == SHA, "whole official ZIP pin differs")
members = {}
with zipfile.ZipFile(io.BytesIO(archive), "r") as stream:
    infos = stream.infolist()
    require(len(infos) == 7 and {x.filename for x in infos} == EXPECTED, "exact seven files differ")
    total = 0
    for info in infos:
        require(not info.is_dir() and not info.flag_bits & 1 and info.file_size <= 1 << 20,
                "member type/encoding bound")
        raw = stream.read(info)
        total += len(raw)
        require(total <= 1 << 20, "full decoded byte bound")
        members[info.filename] = {"bytes": len(raw), "sha256": sha(raw),
                                  "crc32": info.CRC, "text": raw.decode("utf-8")}
remaining()
report = {"schema": "hepta.runtime.existing-source-controls-readback.v1",
          "status": "FULL_READBACK_PASS", "readback_only": True,
          "original_gate_outcome_unchanged": True, "original_run": RUN,
          "original_head": HEAD, "artifact_id": ARTIFACT,
          "zip": {"bytes": SIZE, "sha256": SHA}, "metadata": metadata,
          "members": members, "seconds": time.monotonic() - started,
          "native_executed": False, "source_controls_rerun": False}
raw = (json.dumps(report, sort_keys=True) + "\n").encode()
output = Path(os.environ["RUNNER_TEMP"]) / "view-fixture-control-original-readback"
output.mkdir(mode=0o700)
with (output / "report.json").open("xb") as out:
    out.write(raw); out.flush(); os.fsync(out.fileno())
remaining()
print("VIEW_FIXTURE_ORIGINAL_READBACK_BASE64 " + base64.b64encode(raw).decode(), flush=True)
remaining()
