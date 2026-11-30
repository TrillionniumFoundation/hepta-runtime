"""Offline whole-input contract and actual short child tests; no cloud allocation."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import hepta_colab as A
import whole_inputs as I
import remote_runner as R
import release_dispatcher as D


class Contents:
    def __init__(self, corrupt=False):
        self.files, self.uploads, self.corrupt = {}, 0, corrupt
    def upload(self, local, remote):
        self.uploads += 1
        raw = Path(local).read_bytes()
        self.files[remote] = raw + (b"x" if self.corrupt else b"")


class OfflineProvider(A.OfficialSDKProvider):
    def __init__(self, profile, corrupt=False):
        self.profile, self.runtime = profile, None
        self.contents = Contents(corrupt)
        self.executions = 0
    def read_bytes(self, remote):
        if remote not in self.contents.files:
            raise FileNotFoundError("fixture")
        return self.contents.files[remote]
    def execute(self, job, wrapper, output_hook):
        self.executions += 1


def profile(root):
    return A.Profile(name="fixture", session_name="fixture", state_file=str(root/"sessions.json"),
        endpoint="fixture-endpoint", kernel_id="fixture-kernel", session_id="fixture-session")


def fixture(root, corrupt=False):
    ledger = A.Ledger(root/"ledger")
    p = profile(root); provider = OfflineProvider(p, corrupt)
    engine = A.Engine(p, ledger, provider_factory=lambda _:provider)
    engine._refresh = lambda job_id, _provider:A.public_job(ledger.get(job_id))
    source = root/"original.bin"; source.write_bytes(b"abcd"*18000)
    item = dict(name="weights.bin", path=str(source), **I.pin(source.read_bytes()))
    return engine, ledger, provider, item


class WholeInputControls(unittest.TestCase):
    def test_complete_large_object_claim_once_and_unchanged_control_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, ledger, provider, item = fixture(Path(tmp))
            result = engine.submit("original-key", "pass", inputs=[item])
            job = ledger.get(result["job_id"])
            self.assertEqual(job["inputs"], [{k:v for k,v in item.items() if k!="path"}])
            self.assertEqual(job["artifacts"], [I.RECEIPT])
            self.assertEqual(engine.submit("original-key", "pass", inputs=[item])["job_id"], job["job_id"])
            engine.run(job["job_id"]); engine.run(job["job_id"])
            self.assertEqual((provider.contents.uploads, provider.executions), (1, 1))
            self.assertEqual(ledger.get(job["job_id"])["submit_attempts"], 1)
            self.assertEqual(provider.read_bytes(I.remote_path(job, item["name"])), Path(item["path"]).read_bytes())
            with self.assertRaisesRegex(A.IntegrityError, "control_message_too_large"):
                provider.write_bytes("/content/control", b"x"*65537)

    def test_bad_remote_readback_is_unknown_and_never_resubmitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, ledger, provider, item = fixture(Path(tmp), corrupt=True)
            job = engine.submit("bad-readback", "pass", inputs=[item])
            engine.run(job["job_id"]); engine.run(job["job_id"])
            self.assertEqual((provider.contents.uploads, provider.executions), (1, 0))
            self.assertEqual(ledger.get(job["job_id"])["state"], "unknown")
            with ledger.connection() as db:
                events = [json.loads(x[0]) for x in db.execute(
                    "SELECT details_json FROM events WHERE event='input_stage_finished'")]
            self.assertEqual(len(events), 1); self.assertFalse(events[0]["complete"])

    def test_changed_source_payload_alias_and_local_snapshot_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); engine, ledger, provider, item = fixture(root)
            job = engine.submit("fixed-inputs", "pass", inputs=[item])
            altered = dict(item, name="other.bin")
            with self.assertRaises(A.Conflict):
                engine.submit("fixed-inputs", "pass", inputs=[altered])
            with self.assertRaises(A.IntegrityError):
                engine.submit("bad-hash", "pass", inputs=[dict(item, sha256="a"*64)])
            for name in ("../escape", "/absolute", "a/b", "."):
                with self.assertRaises(I.InputError):
                    I.validate([{k:v for k,v in dict(item,name=name).items() if k!="path"}], engine.profile)
            (ledger.root/"input_objects"/(item["sha256"]+".bin")).write_bytes(b"bad")
            engine.run(job["job_id"])
            self.assertEqual((provider.contents.uploads, provider.executions), (0, 0))
            self.assertEqual(ledger.get(job["job_id"])["state"], "unknown")

    def test_ledger_input_change_cannot_inherit_the_original_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine, ledger, provider, item = fixture(Path(tmp))
            row = engine.submit("bound-inputs", "pass", inputs=[item])
            changed = [{k:v for k,v in dict(item,name="foreign.bin").items() if k!="path"}]
            with ledger.connection() as db:
                db.execute("UPDATE jobs SET inputs_json=? WHERE job_id=?",
                           (A.canonical(changed).decode(), row["job_id"]))
            engine.run(row["job_id"])
            self.assertEqual((provider.contents.uploads, provider.executions), (0, 0))
            self.assertEqual(ledger.get(row["job_id"])["state"], "unknown")

    def test_legacy_schema_migrates_without_identity_change_and_cli_keeps_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); ledger = A.Ledger(root/"ledger")
            old = ledger.submit(profile(root), "legacy", "pass")
            with ledger.connection() as db:
                db.execute("ALTER TABLE jobs DROP COLUMN inputs_json")
            migrated = A.Ledger(ledger.root).get(old["job_id"])
            self.assertEqual(old, migrated)
            args = ["account-a", "run", "submit", "--key", "new", "--code-file", "/code.py",
                    "--input-manifest", "/inputs.json"]
            self.assertEqual(D._parse(args)[1:], ("idempotency_key", "new"))
            with self.assertRaisesRegex(D.DispatchError, "AMBIGUOUS"):
                D._parse(args+["--input-manifest", "/different.json"])

    def remote_case(self, root, corrupt=False):
        cloud = root/"cloud"; cloud.mkdir()
        raw = b"complete-object"*6000
        item = dict(name="weights.bin", **I.pin(raw))
        code = "from pathlib import Path\nimport hashlib,json\nb=Path('inputs/weights.bin').read_bytes()\nPath('result.json').write_text(json.dumps({'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}))\n"
        payload = dict(job_id="original-job", payload_sha256="a"*64, endpoint="fixture",
            kernel_id="fixture-kernel", session_id="fixture-session", remote_dir=str(cloud/"jobs"/"original-job"),
            code=code, code_sha256=A.sha256(code.encode()), artifacts=[I.RECEIPT,"result.json"],
            wall_seconds=10, max_output_bytes=4096, max_artifact_bytes=1<<20,
            inputs=[item], inputs_sha256=A.sha256(A.canonical([item])), profile_hash="b"*64, runner_sha256="c"*64)
        request = {k:payload[k] for k in ("profile_hash","code","artifacts","wall_seconds","runner_sha256","inputs")}
        request["adapter_schema"] = 2
        payload["payload_sha256"] = A.sha256(A.canonical(request))
        Path(I.remote_path(payload,item["name"])).write_bytes(raw if not corrupt else b"z"*len(raw))
        return payload, item

    def test_remote_whole_copy_to_actual_child_and_original_duplicate_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload, item = self.remote_case(Path(tmp))
            with contextlib.redirect_stdout(io.StringIO()):
                R._hepta_main(payload)
                R._hepta_main(payload)
            root = Path(payload["remote_dir"])
            status = json.loads((root/"status.json").read_text())
            receipt = json.loads((root/"work"/I.RECEIPT).read_text())
            result = json.loads((root/"work/result.json").read_text())
            self.assertEqual(status["state"], "succeeded")
            self.assertTrue(status["cloud_execution_stopped"])
            self.assertEqual(result, {k:item[k] for k in ("bytes","sha256")})
            self.assertTrue(receipt["complete"])
            self.assertEqual(receipt["files"], [item])
            self.assertEqual((root/"work/inputs/weights.bin").stat().st_mode & 0o777, 0o400)

    def test_remote_changed_object_stops_before_any_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload, _ = self.remote_case(Path(tmp), corrupt=True)
            with mock.patch("subprocess.Popen", side_effect=AssertionError("user child")), contextlib.redirect_stdout(io.StringIO()):
                R._hepta_main(payload)
            root = Path(payload["remote_dir"])
            status = json.loads((root/"status.json").read_text())
            receipt = json.loads((root/"work"/I.RECEIPT).read_text())
            self.assertEqual(status["state"], "failed")
            self.assertFalse(status["execution_started"])
            self.assertFalse(receipt["complete"])
            self.assertFalse((root/"work/result.json").exists())


if __name__ == "__main__":
    unittest.main()
