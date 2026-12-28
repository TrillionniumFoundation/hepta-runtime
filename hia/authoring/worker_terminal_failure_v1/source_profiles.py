# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact source selections for the unchanged finite Worker custody controls.

Each entry is a build input, never an execution receipt. Historical execution
stays attached to its original Core, Runtime and host. Both compiler images
must reproduce the same pinned terminal and ledger policy bytes.
"""
from __future__ import annotations

CURRENT = "current"
CONNECTED_VERITY = "current-connected-fsverity-user-manager"
SEALED_APPARMOR = "current-sealed-apparmor-user-manager"
HISTORICAL = "historical-e813"
SYSTEM_MANAGER = "current-system-manager-owned-parent"
SYSTEM_MANAGER_SUDO_N = "current-system-manager-owned-parent-sudo-n"
SYSTEM_MANAGER_INSTALLED = "current-system-manager-installed-gateway"
SOURCE_PROFILES = {
    HISTORICAL: {
        "core": "e8135d70116bd9894dd738e5cf7aca4a6b6cdca9",
        "terminal_profile": "same-boot-native-terminal-development-v1",
        "compiler_source_bytes": 471232,
        "compiler_source_sha256": "aa97df7c4e635a6723ed4074f1b794ec8a2beab920754d055b8181ed94ac5b8c",
        "compiler_image_bytes": 627843,
        "compiler_image_sha256": "515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a",
    },
    CURRENT: {
        "core": "9738df89098e57a3a5833ec0d72509064bab4322",
        "terminal_profile": "same-boot-native-terminal-development-v2",
        "compiler_source_bytes": 468872,
        "compiler_source_sha256": "30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35",
        "compiler_image_bytes": 628108,
        "compiler_image_sha256": "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96",
    },
}
SOURCE_PROFILES[CONNECTED_VERITY] = dict(SOURCE_PROFILES[CURRENT])
SOURCE_PROFILES[SEALED_APPARMOR] = dict(SOURCE_PROFILES[CURRENT])
SOURCE_PROFILES[SYSTEM_MANAGER] = {
    **SOURCE_PROFILES[CURRENT],
    "terminal_profile": "same-boot-system-manager-owned-parent-development-v1",
}
SOURCE_PROFILES[SYSTEM_MANAGER_SUDO_N] = {
    **SOURCE_PROFILES[CURRENT],
    "terminal_profile": "same-boot-system-manager-owned-parent-sudo-n-development-v1",
}
SOURCE_PROFILES[SYSTEM_MANAGER_INSTALLED] = {
    **SOURCE_PROFILES[CURRENT],
    "terminal_profile": "same-boot-system-manager-installed-gateway-development-v1",
}
BRIDGE_PATHS = (
    "hepta/hia_loaded_source.py",
    "hepta/hia_native_admission_io.py",
    "hepta/hia_json_preflight_native.py",
    "hepta/hia_installed_release_ledger_protocol.py",
    "hepta/hia_installed_release_ledger_native.py",
    "hepta/hia_installed_release_journal.py",
    "hepta/hia_installed_release_helper_ops.py",
    "tools/hia_installed_release_ledger_helper.py",
)


def selected(name=CURRENT):
    if type(name) is not str or name not in SOURCE_PROFILES:
        raise ValueError("an explicit fixed Worker source profile is required")
    return dict(SOURCE_PROFILES[name])


def manager_scope(name=CURRENT):
    selected(name)
    return {SYSTEM_MANAGER: "system-manager-owned-parent-v1",
        SYSTEM_MANAGER_SUDO_N: "system-manager-owned-parent-sudo-n-v1",
        SYSTEM_MANAGER_INSTALLED: "system-manager-installed-gateway-v1"}.get(name)


def compiler_profile(image_sha256):
    for name, profile in SOURCE_PROFILES.items():
        if image_sha256 == profile["compiler_image_sha256"]:
            return name, dict(profile)
    raise ValueError("unsupported fixed Worker compiler image")
