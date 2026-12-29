"""Finite reader/source controls; no guest or installed Worker is qualified."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).with_name("hia_installed_terminal_guest.py")
spec = importlib.util.spec_from_file_location("guest_observer", path)
guest = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), guest.__dict__)


class GuestObserverControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-guest-reader-", dir="/dev/shm")
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_reader_keeps_exact_regular_bytes_and_refuses_alias_and_write_authority(self):
        path = self.root / "input"
        path.write_bytes(b"actual immutable input\x00\xff")
        path.chmod(0o600)
        raw, observed = guest.ordinary(path, 64)
        self.assertEqual(raw, path.read_bytes())
        self.assertEqual(observed["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(observed["native9"], guest.stamp(path.stat()))
        alias = self.root / "alias"
        alias.symlink_to(path)
        with self.assertRaises(ValueError): guest.ordinary(alias, 64)
        with self.assertRaises(ValueError): guest.ordinary(path, 1)
        path.chmod(0o660)
        with self.assertRaises(ValueError): guest.ordinary(path, 64)
        path.chmod(0o600)
        path.write_bytes(b"")
        with self.assertRaises(ValueError): guest.ordinary(path, 64)

    def git(self, *args):
        result = subprocess.run(["/usr/bin/git", "-C", str(self.root), *args],
                                capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.decode().strip()

    def test_source_requires_exact_clean_head_and_rejects_redirected_git(self):
        self.git("init", "-q")
        (self.root / "source.py").write_text("value = 1\n")
        self.git("add", "source.py")
        self.git("-c", "user.name=Finite Source Control", "-c", "user.email=control@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "private source control")
        revision, tree = self.git("rev-parse", "HEAD"), self.git("rev-parse", "HEAD^{tree}")
        result = guest.source(self.root, revision, tree)
        self.assertEqual((result["revision"], result["tree"]), (revision, tree))
        with self.assertRaises(ValueError): guest.source(self.root, "0" * 40, tree)
        with self.assertRaises(ValueError): guest.source(self.root, revision, "0" * 40)
        with patch.dict(os.environ, {"GIT_DIR": str(self.root / ".git")}):
            with self.assertRaises(ValueError): guest.source(self.root, revision, tree)
        (self.root / "source.py").write_text("value = 2\n")
        with self.assertRaises(ValueError): guest.source(self.root, revision, tree)

    def test_untracked_sources_are_not_silently_accepted(self):
        self.git("init", "-q")
        (self.root / "source.py").write_text("value = 1\n")
        self.git("add", "source.py")
        self.git("-c", "user.name=Finite Source Control", "-c", "user.email=control@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "private source control")
        revision, tree = self.git("rev-parse", "HEAD"), self.git("rev-parse", "HEAD^{tree}")
        (self.root / "untracked.py").write_text("value = 3\n")
        with self.assertRaises(ValueError): guest.source(self.root, revision, tree)


if __name__ == "__main__":
    unittest.main()
