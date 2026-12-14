#!/usr/bin/env python3
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("chatgpt_bridge",ROOT/"deploy/chatgpt_mcp_bridge.py")
B=importlib.util.module_from_spec(spec);spec.loader.exec_module(B)

class ChatGPTBridge(unittest.TestCase):
    def test_compatibility_entry_point_keeps_module_globals_patchable(self):
        with mock.patch.object(B,"ALLOWED_TOOLS",{"fixture_read"}):
            self.assertIsNone(B.inspect_request({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fixture_read","arguments":{}}}))
            self.assertIsNotNone(B.inspect_request({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"host_list","arguments":{}}}))

    def test_deployment_source_remains_standalone(self):
        with tempfile.TemporaryDirectory() as d:
            bridge=pathlib.Path(d)/"bridge.py"
            shutil.copyfile(ROOT/"deploy/readonly-bridge/bridge.py",bridge)
            result=subprocess.run([sys.executable,"-I","-B",str(bridge),"--help"],cwd=d,capture_output=True,text=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn("--token-file",result.stdout)
            self.assertIn("--stdio",result.stdout)

    def test_allowlist_is_exact_and_read_only(self):
        self.assertEqual(B.ALLOWED_TOOLS,{
            "host_list","process_status","file_info",
            "stream_handoff_list","stream_handoff_status","stream_handoff_read","document_read",
        })
        for name in B.ALLOWED_TOOLS:
            self.assertIsNone(B.inspect_request({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{}}}))

    def test_mutating_and_unknown_tools_are_denied(self):
        for name in ("shell_start","host_signal","sudo_start","process_start","pty_write","binary_write","document_write","not_a_tool"):
            error=B.inspect_request({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":{}}})
            self.assertEqual(error["error"]["code"],-32601)

    def test_unknown_methods_are_denied(self):
        error=B.inspect_request({"jsonrpc":"2.0","id":9,"method":"resources/read","params":{}})
        self.assertEqual(error["id"],9);self.assertEqual(error["error"]["code"],-32601)

    def test_discovery_filter_removes_write_tools_and_sets_annotations(self):
        request={"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
        response={"jsonrpc":"2.0","id":2,"result":{"tools":[
            {"name":"host_list","inputSchema":{"type":"object"}},
            {"name":"shell_start","inputSchema":{"type":"object"}},
        ]}}
        filtered=B.filter_response(request,response)
        self.assertEqual([t["name"] for t in filtered["result"]["tools"]],["host_list"])
        ann=filtered["result"]["tools"][0]["annotations"]
        self.assertEqual(ann,{"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False})

    def test_initialize_rebrands_only_server_name(self):
        req={"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
        response={"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"private","version":"9"}}}
        out=B.filter_response(req,response)
        self.assertEqual(out["result"]["serverInfo"]["name"],"hepta-chatgpt-readonly")
        self.assertEqual(out["result"]["serverInfo"]["version"],"9")
        self.assertEqual(out["result"]["protocolVersion"],"2025-06-18")

    def test_private_token_file_policy(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/"token";p.write_bytes(b"secret")
            os.chmod(p,0o600)
            self.assertEqual(B.private_file(p),b"secret")
            os.chmod(p,0o644)
            with self.assertRaises(PermissionError):B.private_file(p)

    def test_http_socket_is_private_from_bind_and_restores_umask(self):
        for fail_constructor in (False, True):
            with self.subTest(fail_constructor=fail_constructor), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                token = root / "token"
                token.write_bytes(b"fixture-secret")
                token.chmod(0o600)
                socket_path = root / "bridge.sock"
                initial_modes = []

                class StartupServer(B.UnixThreadingHTTPServer):
                    def server_activate(self):
                        # Observe the bound inode before main's later chmod.
                        initial_modes.append(socket_path.stat().st_mode & 0o777)
                        super().server_activate()
                        if fail_constructor:
                            raise OSError("fixture constructor failure")

                    def serve_forever(self, poll_interval=0.5):
                        pass

                previous_umask = os.umask(0o022)
                try:
                    argv = ["bridge", "--socket", str(socket_path), "--token-file", str(token)]
                    with mock.patch.object(B, "UnixThreadingHTTPServer", StartupServer), mock.patch.object(sys, "argv", argv):
                        if fail_constructor:
                            with self.assertRaisesRegex(OSError, "fixture constructor failure"):
                                B.main()
                        else:
                            B.main()
                    self.assertEqual(os.umask(0o022), 0o022)
                    self.assertEqual(initial_modes, [0o600])
                finally:
                    os.umask(previous_umask)

    def test_batch_filter_maps_by_jsonrpc_id(self):
        req=[
            {"jsonrpc":"2.0","id":"a","method":"initialize","params":{}},
            {"jsonrpc":"2.0","id":"b","method":"tools/list","params":{}},
        ]
        resp=[
            {"jsonrpc":"2.0","id":"b","result":{"tools":[{"name":"host_list"},{"name":"process_start"}]}},
            {"jsonrpc":"2.0","id":"a","result":{"serverInfo":{"name":"old"}}},
        ]
        out=B.filter_response(req,resp)
        by={v["id"]:v for v in out}
        self.assertEqual([t["name"] for t in by["b"]["result"]["tools"]],["host_list"])
        self.assertEqual(by["a"]["result"]["serverInfo"]["name"],"hepta-chatgpt-readonly")

if __name__=="__main__":unittest.main(verbosity=2)
