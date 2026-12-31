"""New reader controls; no runtime or MCP process is started by these tests."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("mac_public", HERE / "qualify_macos_private_public_subset.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
ACTUAL = Path("/Users/qianqi/hia-runtime6f5b66-b0a7-mac-a79e-r1/mac-product-build-r1/REPORT.json")


class BuildReaderControls(unittest.TestCase):
    def setUp(self):
        raw = ACTUAL.read_bytes()
        self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), m.BUILD_REPORT_PIN)
        self.build = json.loads(raw)
        b = self.build
        self.args = SimpleNamespace(runtime_commit=m.BUILD_RUNTIME, runtime_tree=m.BUILD_RUNTIME_TREE,
            core_commit=m.BUILD_CORE, core_tree=m.BUILD_CORE_TREE,
            runtime_source=b["commands"][0]["cwd"], core_source=b["commands"][1]["argv"][3],
            binary=b["binaries"]["hepta-runtime"]["path"], build_receipt=str(ACTUAL),
            build_receipt_sha256=m.BUILD_REPORT_PIN[1])
        self.image = m.capture(self.args.binary)[1]

    def rejected(self, change):
        b = copy.deepcopy(self.build)
        change(b)
        with self.assertRaises((ValueError, KeyError, TypeError)):
            m.admit_build_metadata(b, self.args, self.image)

    def test_original_complete_build_and_argument_refusal_scopes(self):
        pair = m.admit_build_metadata(self.build, self.args, self.image)
        self.assertEqual(pair, self.build["source_pair"])
        self.assertEqual(self.build["status"], "PASS")

    def test_other_or_promoted_wrapper_states_refused(self):
        for field, value in (("status", "FAIL"), ("phase", "cargo-build"),
                             ("mac_cli_executed", False), ("mac_runtime_built", False),
                             ("jobctl_argument_refusal_checked", False), ("direct_child_namespace_echild", False)):
            with self.subTest(field=field):
                self.rejected(lambda b: b.__setitem__(field, value))

    def test_source_pair_and_physical_preservation_required(self):
        self.rejected(lambda b: b["source_pair"]["runtime"].__setitem__("commit", "0" * 40))
        for field in ("runtime_source_unchanged", "core_source_unchanged", "toolchain_unchanged"):
            with self.subTest(field=field):
                self.rejected(lambda b: b.__setitem__(field, False))
        self.rejected(lambda b: b.__setitem__("evidence_errors", ["unconfirmed source"]))

    def test_other_failure_causes_and_command_results_refused(self):
        self.rejected(lambda b: b.__setitem__("error", {"type": "ValueError", "message": "timeout"}))
        self.rejected(lambda b: b["commands"][4].__setitem__("expected_returncode", 0))
        self.rejected(lambda b: b["commands"][4].__setitem__("expected_returncode", True))
        self.rejected(lambda b: b["commands"][2].__setitem__("returncode", 1))
        self.rejected(lambda b: b["commands"][2].__setitem__("returncode", False))
        self.rejected(lambda b: b["commands"][3].__setitem__("status", "FAIL"))
        self.rejected(lambda b: b["commands"][4].__setitem__("returncode", 0))

    def test_original_argv_budget_and_order_required(self):
        self.rejected(lambda b: b["commands"][2]["argv"].remove("--locked"))
        self.rejected(lambda b: b["commands"][4]["argv"].append("status"))
        self.rejected(lambda b: b["commands"][5]["argv"].__setitem__(3, "/other/runtime"))
        self.rejected(lambda b: b["commands"][6]["argv"].__setitem__(3, "/other/core"))
        self.rejected(lambda b: b["commands"][2].__setitem__("timeout_seconds", 3600))
        self.rejected(lambda b: b["commands"].reverse())
        self.rejected(lambda b: b["commands"].append(copy.deepcopy(b["commands"][2])))
        for value in (float("nan"), float("inf"), -1, 1801):
            with self.subTest(value=value):
                self.rejected(lambda b: b["commands"][2].__setitem__("elapsed_seconds", value))

    def test_image_bytes_inode_and_selected_path_required(self):
        for field, value in (("path", "/other/runtime"), ("sha256", "0" * 64), ("bytes", 1)):
            with self.subTest(field=field):
                self.rejected(lambda b: b["binaries"]["hepta-runtime"].__setitem__(field, value))
        self.rejected(lambda b: b["binaries"]["hepta-runtime"]["identity"].__setitem__(1, 1))

    def test_no_other_qualification_can_be_inherited(self):
        for field in ("mac_mcp_qualified", "mac_installed_or_recovered", "whole_release_qualified",
                      "native_worker_release_qualified", "prior_qualification_inherited"):
            with self.subTest(field=field):
                self.rejected(lambda b: b.__setitem__(field, True))

    def before(self):
        return {name.title(): {"rows": {p: {"identity": ident} for p, ident in
            json.loads(Path(self.build[name + "_source_before"]["path"]).read_bytes()).items()}}
            for name in ("runtime", "core")}

    def test_actual_original_capture_reading_binds_completed_build(self):
        result = m.admit_build_receipt(self.args, self.image, self.before())
        self.assertEqual(result["original_wrapper_status"], "PASS")
        self.assertFalse(result["original_wrapper_reclassified"])
        self.assertFalse(result["whole_runtime_release_qualified"])
        self.assertEqual(result["original_capture_files"], 19)

    def test_original_retained_capture_substitution_refused(self):
        actual_capture = m.capture
        target = self.build["commands"][4]["stderr"]["path"]
        def changed(path, *args, **kwargs):
            raw, row = actual_capture(path, *args, **kwargs)
            if str(path) == target:
                raw += b"changed"
                row = {**row, "bytes": len(raw), "sha256": m.sha(raw)}
            return raw, row
        with patch.object(m, "capture", side_effect=changed), self.assertRaises(ValueError):
            m.admit_build_receipt(self.args, self.image, self.before())

    def test_source_physical_identity_change_refused(self):
        before = self.before()
        row = next(iter(before["Runtime"]["rows"].values()))
        row["identity"][1] += 1
        with self.assertRaises(ValueError):
            m.admit_build_receipt(self.args, self.image, before)


class ExecutionPolicyControls(unittest.TestCase):
    def test_complete_request_reaches_exact_execution_policy_refusal(self):
        calls = []
        def reply(name, arguments):
            calls.append((name, arguments))
            self.assertEqual(name, "process_start")
            self.assertEqual(arguments, {"host": m.HOST, "executable": "/usr/bin/true",
                "args": [], "timeout_seconds": 3,
                "idempotency_key": "mac-public-execution-policy-refusal-v1"})
            return {"isError": True, "content": [{"type": "text", "text":
                "process execution is disabled for host `" + m.HOST + "`"}]}
        result = m.remote_execution_denied(SimpleNamespace(raw_call=reply))
        self.assertEqual(len(calls), 1)
        self.assertTrue(result["fully_specified_request"])
        self.assertEqual(result["reason"], "execution_policy_disabled")

    def test_parameter_and_other_refusals_are_not_execution_policy(self):
        for text in ("idempotency_key is mandatory and must contain 1..256 nonblank bytes",
                     "unknown host", "request audit unavailable; dispatch refused",
                     "process execution is disabled for host `another-host`"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                m.remote_execution_denied(SimpleNamespace(raw_call=lambda *_:
                    {"isError": True, "content": [{"type": "text", "text": text}]}))

    def test_success_or_malformed_error_cannot_qualify(self):
        text = "process execution is disabled for host `" + m.HOST + "`"
        for raw in ({"isError": False, "content": [{"type": "text", "text": text}]},
                    {"isError": True, "content": []},
                    {"isError": True, "content": [{"type": "image", "text": text}]},
                    {"isError": True, "content": [{"type": "text", "text": text}, {}]}):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                m.remote_execution_denied(SimpleNamespace(raw_call=lambda *_: raw))

    def test_jsonrpc_error_cannot_qualify(self):
        def refused(*_):
            raise RuntimeError({"code": -32602, "message": "invalid parameters"})
        with self.assertRaises(RuntimeError):
            m.remote_execution_denied(SimpleNamespace(raw_call=refused))


if __name__ == "__main__":
    unittest.main(verbosity=2)
