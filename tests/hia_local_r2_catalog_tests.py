#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Keep the separate R2 process and retained shared profiles distinguishable."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))

from hia_mcp_catalog import registered_tools, verify_native
from verify_hia_r2_catalog import CATALOG, verify_standalone


class LocalR2Tests(unittest.TestCase):
    def setUp(self):
        self.tools = json.loads(CATALOG.read_bytes())["tools"]

    def test_exact_complete_stdio(self):
        incoming = {"result": {"tools": self.tools}, "jsonrpc": "2.0", "id": 2}
        self.assertEqual(verify_standalone(incoming), self.tools)
        self.assertEqual(self.tools[-1]["name"], "hia_slot_status")

    def test_no_cross_profile_fallback(self):
        for profile in ("default", "c703-native-v1"):
            shared = registered_tools(profile)
            self.assertEqual(len(shared), 11)
            with self.assertRaises(ValueError):
                verify_native(self.tools, profile)
            with self.assertRaises(ValueError):
                verify_standalone(shared)

    def test_reject_partial_reordered_mutated_and_mixed(self):
        changed = copy.deepcopy(self.tools)
        changed[-1]["inputSchema"]["required"].remove("context")
        for observation in (self.tools[:-1], self.tools[::-1], changed,
                            self.tools + [{"name": "extra"}], self.tools + self.tools[-1:],
                            {"result": {"tools": self.tools, "nextCursor": None}},
                            {"result": {"tools": self.tools}, "error": {"code": -1}}):
            with self.assertRaises(ValueError):
                verify_standalone(observation)


if __name__ == "__main__":
    unittest.main()
