# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Unprivileged plan/package controls; actual install is the separate CI lane."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from test_gateway import config

spec = importlib.util.spec_from_file_location("gateway_installer", Path(__file__).with_name("install.py"))
i = importlib.util.module_from_spec(spec); spec.loader.exec_module(i)


class InstallationContractControls(unittest.TestCase):
    def test_sudoers_rule_names_one_digest_bound_zero_argument_gateway(self):
        selected = config(); rule = i.sudoers_rule(selected).decode()
        actual = rule.splitlines()[1]
        self.assertEqual(actual, '#1001 ALL=(root:root) NOPASSWD: NOSETENV: sha256:' + 'a' * 64
            + ' /usr/local/libexec/hepta-worker-manager/u1001/' + 'f' * 64 + '/gateway ""')
        self.assertNotIn('*', actual)
        self.assertNotIn('/usr/bin/systemctl', actual)
        self.assertNotIn('/usr/bin/systemd-run', actual)

    def test_trampoline_contains_no_operator_selected_c_or_path_injection(self):
        for path in ('relative', '/tmp/../root', '/tmp/x";system("id");', '/tmp/x\n#include<x>'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                i.trampoline_source(path, '/usr/local/libexec/policy.py')

    def test_actual_fixed_trampoline_compiles_and_refuses_nonroot_or_extra_argv(self):
        compiler = shutil.which('cc')
        self.assertIsNotNone(compiler, 'source-control environment requires its original C compiler')
        self.assertNotEqual(os.geteuid(), 0, 'this control is deliberately unprivileged')
        with tempfile.TemporaryDirectory(prefix='hia-gateway-c-source-control-') as temporary:
            root = Path(temporary)
            source = i.trampoline_source('/usr/bin/python3.12',
                '/usr/local/libexec/hepta-worker-manager/u1001/' + 'f' * 64 + '/policy.py')
            (root / 'gateway.c').write_bytes(source)
            built = subprocess.run([compiler, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fPIE', '-pie', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2', '-Wl,-z,relro,-z,now',
                '-o', str(root / 'gateway'), str(root / 'gateway.c')], capture_output=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr)
            for args in ([], ['extra']):
                result = subprocess.run([str(root / 'gateway'), *args], capture_output=True, timeout=2,
                    env={'SUDO_UID': '1001', 'SUDO_GID': '1001', 'LD_PRELOAD': '', 'PYTHONPATH': str(root)})
                self.assertEqual((result.returncode, result.stdout, result.stderr), (64, b'', b''))

    def test_plan_has_no_installation_side_effects_or_execution_qualification(self):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(i.__file__)), 'plan'],
            capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan['status'], 'PLAN_ONLY')
        self.assertTrue(plan['requires_administrator_installation'])
        self.assertTrue(plan['sudoers_one_exact_gateway'])
        self.assertFalse(plan['default_route_changed'])
        self.assertFalse(plan['apparmor_policy_changed'])
        self.assertFalse(plan['global_sysctl_changed'])
        self.assertEqual(plan['installer_sha256'], i.digest(Path(i.__file__).read_bytes()))
        self.assertEqual(plan['policy_sha256'], i.digest(Path(i.__file__).with_name('gateway.py').read_bytes()))

    def test_wrong_reviewed_package_digest_refuses_before_policy_exec(self):
        with patch.object(i, 'capture', return_value=(b'raise RuntimeError("must not execute")', {})):
            with self.assertRaisesRegex(ValueError, 'package SHA256 differs'):
                i.load_policy(privileged=True, expected_installer='0' * 64, expected_policy='0' * 64)

    def test_real_nonroot_package_cannot_be_loaded_as_installed_root_authority(self):
        with self.assertRaises(ValueError):
            i.capture(Path(i.__file__), private_root=True)



class OriginalInstallerCommandControls(unittest.TestCase):
    def invoke(self, source, timeout=2):
        return i.run_owned([sys.executable, '-I', '-S', '-B', '-c', source], timeout)

    def test_actual_nonzero_preserves_original_bytes_and_exit_without_retry(self):
        stdout = b'original stdout' + bytes((0, 255, 10))
        stderr = b'original visudo failure' + bytes((0, 254, 10))
        with self.assertRaises(ValueError) as rejected:
            self.invoke('import os; os.write(1, ' + repr(stdout) + '); os.write(2, '
                + repr(stderr) + '); raise SystemExit(7)')
        receipt = getattr(rejected.exception, 'receipt', None)
        self.assertIsNotNone(receipt, 'the failed original command lost its output evidence')
        self.assertEqual(receipt['returncode'], 7)
        self.assertEqual(receipt['original_limit_seconds'], 2)
        self.assertFalse(receipt['repeated'])
        self.assertFalse(receipt['execution_qualified'])
        for name, raw in (('stdout', stdout), ('stderr', stderr)):
            retained = receipt['streams'][name]
            self.assertEqual(bytes.fromhex(retained['retained_hex']), raw)
            self.assertEqual(retained['sha256'], i.digest(raw))
            self.assertEqual((retained['bytes'], retained['retained_bytes'], retained['complete']),
                (len(raw), len(raw), True))

    def check_overflow(self, descriptor, name):
        raw = b'x' * 16385
        with self.assertRaises(ValueError) as rejected:
            self.invoke('import os; os.write(' + str(descriptor) + ', b"x" * 16385)')
        receipt = getattr(rejected.exception, 'receipt', None)
        self.assertIsNotNone(receipt, 'the original output-bound failure lost its evidence')
        self.assertEqual(receipt['returncode'], 0)
        retained = receipt['streams'][name]
        self.assertEqual((retained['bytes'], retained['retained_bytes'], retained['complete']),
            (16385, 16384, False))
        self.assertEqual(bytes.fromhex(retained['retained_hex']), raw[:16384])
        self.assertEqual(retained['sha256'], i.digest(raw))
        self.assertFalse(receipt['execution_qualified'])

    def test_original_stdout_limit_still_refuses_and_marks_partial_retention(self):
        self.check_overflow(1, 'stdout')

    def test_original_stderr_limit_still_refuses_and_marks_partial_retention(self):
        self.check_overflow(2, 'stderr')

    def test_actual_success_keeps_the_existing_receipt_contract(self):
        result = self.invoke('import os; os.write(1, bytes((111, 107, 10))); os.write(2, bytes((110, 111, 116, 101, 10)))')
        self.assertEqual(set(result), {'argv', 'returncode', 'stdout_sha256', 'stderr_sha256',
            'stdout_bytes', 'stderr_bytes', 'elapsed_seconds'})
        self.assertEqual((result['returncode'], result['stdout_bytes'], result['stderr_bytes']), (0, 3, 5))
        self.assertEqual(result['stdout_sha256'], i.digest(b'ok' + bytes((10,))))
        self.assertEqual(result['stderr_sha256'], i.digest(b'note' + bytes((10,))))

    def test_spawn_failure_is_not_fabricated_as_a_completed_command(self):
        with tempfile.TemporaryDirectory(prefix='hia-installer-no-command-') as temporary:
            with self.assertRaises(FileNotFoundError):
                i.run_owned([str(Path(temporary) / 'absent')])

    def test_original_timeout_remains_a_timeout_with_owned_reap(self):
        children = []
        popen = i.subprocess.Popen
        def started(*args, **kwargs):
            child = popen(*args, **kwargs); children.append(child); return child
        with patch.object(i.subprocess, 'Popen', side_effect=started), self.assertRaises(subprocess.TimeoutExpired):
            self.invoke('import time; time.sleep(10)', timeout=0.02)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)
        with self.assertRaises(ChildProcessError):
            os.waitpid(children[0].pid, os.WNOHANG)


if __name__ == '__main__': unittest.main()
