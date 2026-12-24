#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Closed original private SSH selection before the actual MCP transport."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location("hosted_module",Path(__file__).with_name("hia_hosted_scalar_module_mcp_integration.py"))
h=importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)


class PrivateConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        home=Path(self.temp.name).resolve()
        self.ssh=Mock()
        self.ssh.directory=home
        self.ssh.ssh_config_file=home/"ssh_config"
        self.ssh.ssh_config_file.write_text("test-only original config")
        self.ssh.ssh_config_file.chmod(0o600)
        self.config={"hosts":{"loopback":{}}}

    def test_exact_original_client_bound_before_transport(self):
        h.bind_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        self.assertEqual(self.config["hosts"]["loopback"]["ssh_config_file"],str(self.ssh.ssh_config_file))
        self.ssh.check_selection.assert_called_once()
        h.verify_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        self.assertEqual(self.ssh.check_selection.call_count,2)

    def test_missing_wrong_and_conflicting_config_refused(self):
        with self.assertRaisesRegex(RuntimeError,"default config is refused"):
            h.verify_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        self.ssh.check_selection.assert_not_called()
        self.config["hosts"]["loopback"]["ssh_config_file"]=str(self.ssh.directory/"other")
        with self.assertRaisesRegex(RuntimeError,"conflicting"):
            h.bind_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        with self.assertRaisesRegex(RuntimeError,"default config is refused"):
            h.verify_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        self.ssh.check_selection.assert_not_called()

    def test_insecure_path_and_mode_refused(self):
        self.ssh.ssh_config_file.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError,"owned regular 0600"):
            h.bind_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        self.ssh.ssh_config_file.chmod(0o600)
        real=self.ssh.ssh_config_file
        link=self.ssh.directory/"link";link.symlink_to(real)
        self.ssh.ssh_config_file=link
        with self.assertRaisesRegex(RuntimeError,"path differs"):
            h.bind_private_config(self.config,self.ssh,h.PRIVATE_LOCAL_ENVIRONMENT)
        self.ssh.check_selection.assert_not_called()

    def test_hosted_profile_cannot_inject_private_client(self):
        h.bind_private_config(self.config,self.ssh,"github-disposable-ssh-v1")
        self.assertNotIn("ssh_config_file",self.config["hosts"]["loopback"])
        self.config["hosts"]["loopback"]["ssh_config_file"]=str(self.ssh.ssh_config_file)
        with self.assertRaisesRegex(RuntimeError,"requires the explicit private-local"):
            h.verify_private_config(self.config,self.ssh,"github-disposable-ssh-v1")
        self.ssh.check_selection.assert_not_called()


if __name__=="__main__":
    unittest.main()
