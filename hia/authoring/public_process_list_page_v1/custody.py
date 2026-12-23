# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind qualification to the actual pinned Hepta source and support closure.

This is a checked input observation, not an atomic filesystem snapshot or a
security boundary against another process with the same operating-system UID.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import subprocess
import sys

CONTRACT = 'docs/HIA_SELFHOST_CORE_SUPPORT.json'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


class CoreCustody:
    def __init__(self, root, commit, output, driver, driver_bytes, helper_bytes):
        self.root = Path(root).resolve(strict=True)
        self.commit = commit
        self.driver = Path(driver).resolve(strict=True)
        self.driver_bytes = driver_bytes
        self.helper = Path(__file__).resolve(strict=True)
        self.helper_bytes = helper_bytes
        self._clean()
        pinned = self._git('show', commit + ':' + CONTRACT)
        require((self.root / CONTRACT).read_bytes() == pinned,
                'actual Hepta support contract differs from the pinned Git object')
        self.contract_bytes = pinned
        sys.path.insert(0, str(self.root))
        from tools import hia_selfhost_contract
        require(Path(hia_selfhost_contract.__file__).resolve() == self.root / 'tools/hia_selfhost_contract.py',
                'Hepta support validator imported from another checkout')
        self.validator = hia_selfhost_contract.validated_snapshot
        declared, self.manifest = self.validator(self.root)
        require(declared == json.loads(pinned), 'validated Hepta contract differs from its pinned source')
        raw = (json.dumps(self.manifest, sort_keys=True, indent=2) + '\n').encode()
        (output / 'hepta-source-snapshot.json').write_bytes(raw)
        self.receipt = {'head': commit, 'files': len(self.manifest), 'support_contract': identity(pinned),
                        'source_manifest': identity(raw), 'complete_source_contract_checked': True,
                        'input_and_output_observations_equal': False,
                        'driver': identity(driver_bytes), 'helper': identity(helper_bytes)}

    def _git(self, *args):
        return subprocess.run(['git', '-C', str(self.root), *args], check=True,
                              capture_output=True, timeout=30).stdout

    def _clean(self):
        require(self._git('rev-parse', 'HEAD').decode().strip() == self.commit,
                'selected current Hepta source differs')
        require(not self._git('status', '--porcelain=v1', '--untracked-files=all'),
                'selected Hepta checkout has tracked or untracked changes')

    def finish(self):
        require(self.driver.read_bytes() == self.driver_bytes and self.helper.read_bytes() == self.helper_bytes,
                'qualification driver or custody helper changed during execution')
        declared, after = self.validator(self.root)
        require(after == self.manifest and declared == json.loads(self.contract_bytes),
                'actual Hepta source/support closure changed during qualification')
        require((self.root / CONTRACT).read_bytes() == self.contract_bytes,
                'actual Hepta contract bytes changed during qualification')
        self._clean()
        return {**self.receipt, 'input_and_output_observations_equal': True}
