"""Exercise the fixed deployment closure with original proof bytes, without a gate."""
from pathlib import Path
import hashlib
import json
import os
import sys
import tempfile
import time
import zipfile
from unittest import mock

ROOT = Path(__file__).absolute().parent
sys.path.insert(0, str(ROOT))
import continuation_control as control
import continuation_identity as identity

def main():
    started=time.monotonic_ns()
    manifest_raw=identity.held_read(ROOT/"deployment-manifest.json")
    manifest,_=control.read_manifest(ROOT/"deployment-manifest.json",hashlib.sha256(manifest_raw).hexdigest())
    original=ROOT.parent/"runtime-r8-original900-v1/actual-run/collector-original"
    expected={
        "15831513625.zip":(9673262,"637e86fe72ece369d51905608b0e19222ba725778422ed8c76c4dfe6804f1583"),
        "15830659827.zip":(26844703,"cd4ec9d05b416891d63a129ac2a56ff8e447279d82beaeca274af1069614d660")}
    for name,(size,digest) in expected.items():
        raw=identity.held_read(original/name)
        assert len(raw)==size and hashlib.sha256(raw).hexdigest()==digest
    with tempfile.TemporaryDirectory(prefix="hia-continuation-actual-proof-") as directory:
        owned=Path(directory).resolve();reader=owned/"reader";transport=owned/"transport"
        (reader/"seal").mkdir(parents=True);transport.mkdir()
        with zipfile.ZipFile(original/"15831513625.zip") as archive:
            (reader/"seal/complete-semantic-values.json.gz").write_bytes(archive.read("seal/complete-semantic-values.json.gz"))
        with zipfile.ZipFile(original/"15830659827.zip") as archive:
            (transport/"transport.json").write_bytes(archive.read("transport.json"))
        # Source-only fixture: this is not a claim of a current Actions job.
        with mock.patch.dict(os.environ,{"GITHUB_SHA":"0"*40}):
            actual=control.prepare(manifest,ROOT/"deployment-support-fixture",ROOT,reader,transport,
                                   owned/"control",owned/"proof","0"*40)
        assert actual["origin"]["native_invocation"]=="47239181793-1"
        assert actual["new_gate_qualified"] is False
    elapsed=time.monotonic_ns()-started
    assert elapsed < 60_000_000_000
    result={"schema":"hepta.runtime.continuation-fixed-proof-deployment.v1","status":"PASS",
            "elapsed_ns":elapsed,"budget_seconds":60,"manifest":identity.pin(manifest_raw),"actual":actual,
            "complete_original_zip_pins_verified":expected,"source_fixture_full_repository_admission":False,
            "current_actions_identity_qualified":False,"native_executed":False,
            "installed_gate_executed":False,"original_sources_and_reports_modified":False}
    output=ROOT/"deployment-actual-proof-v1.json"
    with output.open("xb") as stream:stream.write(identity.encoded(result));stream.flush();os.fsync(stream.fileno())
    assert time.monotonic_ns()-started < 60_000_000_000
    print(json.dumps({"status":"PASS","elapsed_ns":elapsed,"report":identity.pin(identity.held_read(output))},sort_keys=True))
if __name__=="__main__":
    main()
