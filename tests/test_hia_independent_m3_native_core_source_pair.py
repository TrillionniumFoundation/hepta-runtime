#!/usr/bin/env python3
"""Exact independent M3/native-Core source scope; no native qualification."""
import hashlib
import json
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = '.github/workflows/hia-m3-native-core-source-pair.yml'
PAIR = 'config/hia-m3-d0be-source-pair.json'
ACTIVE_CORE = '82624c4070a947982595e49b49d1a428675f6dd0'
M3_RUNTIME = 'b8a4cf5a86c02bc153b885eefc3faac570ea2b33'
M3_CORE = 'd0be133fa5ba249fcf48f7793f8cda4b7cbd6bb8'
ORIGINAL_WORKFLOW_SHA256 = '7405805e3fe60bd18fac46fba20d53a0930689ed730230e3792a2b30cdf09bfc'
ORIGINAL_PAIR_SHA256 = '1b746f23945077ca86e7047145af6ac4608c12813e1dc779574200e672978006'
ORIGINAL_CURRENT_WORKFLOW_SHA256 = '2774b4116b302b38a7eaa26ceac0a6339c6772b51217737fb8936cd42414631b'
TRANSFORMS = [('name: HIA current v9 module, native Core and M3\n', 'name: Independent d0be M3 native Core source pair\n', 1), ("on:\n  push:\n    branches: [main]\n    paths:\n      - 'config/hia-source-pair.json'\n      - 'src/**'\n      - 'Cargo.toml'\n      - 'Cargo.lock'\n      - 'vendor/**'\n      - 'deploy/hia_mcp_catalog.py'\n      - 'deploy/mcp_tool_contract.py'\n      - 'deploy/contracts/hepta-hia-agent-native-v1.json'\n      - 'scripts/sync_hia_catalog.py'\n      - 'scripts/test_sync_hia_catalog.py'\n      - 'scripts/check_hia_source_pair.py'\n      - 'scripts/test_hia_source_pair.py'\n      - 'scripts/hia_current_module_core_ci.py'\n      - 'scripts/test_hia_current_module_core_ci.py'\n      - 'tests/hia_native_helper_mcp_integration.py'\n      - 'tests/test_hia_native_helper_mcp_integration.py'\n      - 'tests/test_hia_existing_dev_ssh.py'\n      - 'tests/hia_private_local_ssh.py'\n      - 'tests/test_hia_private_local_ssh.py'\n      - '.github/workflows/hia-current-module-core.yml'\n  workflow_dispatch:\n\n", 'on:\n  workflow_dispatch:\n\n', 1), ('env:\n  CARGO_INCREMENTAL:', "env:\n  M3_RUNTIME_SOURCE_SHA: 'b8a4cf5a86c02bc153b885eefc3faac570ea2b33'\n  M3_CORE_SOURCE_SHA: 'd0be133fa5ba249fcf48f7793f8cda4b7cbd6bb8'\n  CARGO_INCREMENTAL:", 1), ('    name: Exact source pair and three module compiler MCP profiles\n', '    name: Original b8 and d0be four module compiler MCP profiles\n', 1), ('${{ github.sha }}', '${{ env.M3_RUNTIME_SOURCE_SHA }}', 10), ('        run: mkdir -m 700 "$RUNNER_TEMP/hia-current-module-core"\n', '        run: |\n          mkdir -m 700 "$RUNNER_TEMP/hia-current-module-core"\n          printf \'%s\\n\' "dispatcher=$GITHUB_SHA" "runtime=$M3_RUNTIME_SOURCE_SHA" "hepta=$M3_CORE_SOURCE_SHA" \\\n            "scope=independent retained d0be M3 native Core source pair; not current Core826 qualification" \\\n            > "$RUNNER_TEMP/hia-current-module-core/independent-source-scope.txt"\n', 1), ('          python3 -I -B scripts/hia_current_module_core_ci.py source \\\n            --pair config/hia-source-pair.json \\\n', '          python3 -I -B -c \'import hashlib,json,pathlib,os; raw=pathlib.Path("config/hia-source-pair.json").read_bytes(); assert hashlib.sha256(raw).hexdigest()=="1b746f23945077ca86e7047145af6ac4608c12813e1dc779574200e672978006"; assert json.loads(raw)["hepta_source_sha"]==os.environ["M3_CORE_SOURCE_SHA"]\'\n          python3 -I -B scripts/hia_current_module_core_ci.py source \\\n            --pair config/hia-source-pair.json \\\n', 1), ('name: hia-current-module-core-${{ env.M3_RUNTIME_SOURCE_SHA }}-', 'name: hia-independent-m3-native-core-${{ env.M3_RUNTIME_SOURCE_SHA }}-', 1)]

def original_workflow(raw):
    text = raw.decode("utf-8")
    for old, new, count in reversed(TRANSFORMS):
        if text.count(new) != count:
            raise ValueError("independent M3 source transformation differs")
        text = text.replace(new, old)
    if hashlib.sha256(text.encode()).hexdigest() != ORIGINAL_WORKFLOW_SHA256:
        raise ValueError("original M3 workflow body or budget differs")
    return text

class IndependentM3NativeCoreSourceControls(unittest.TestCase):
    def setUp(self):
        self.raw = (ROOT / WORKFLOW).read_bytes()

    def test_original_complete_workflow_projection(self):
        text = original_workflow(self.raw)
        self.assertIn("timeout-minutes: 60", text)
        self.assertIn("175 native calls", text)
        self.assertIn("16 new native calls", text)
        self.assertEqual(text.count("if: always()"), 4)

    def test_active_current_pair_remains_distinct(self):
        active = json.loads((ROOT / "config/hia-source-pair.json").read_bytes())
        m3_raw = (ROOT / PAIR).read_bytes()
        self.assertEqual(hashlib.sha256(m3_raw).hexdigest(), ORIGINAL_PAIR_SHA256)
        m3 = json.loads(m3_raw)
        self.assertEqual(active["hepta_source_sha"], ACTIVE_CORE)
        self.assertEqual(m3["hepta_source_sha"], M3_CORE)
        self.assertNotEqual(active["catalog_sha256"], m3["catalog_sha256"])
        self.assertFalse(active["production_activated"])
        self.assertFalse(m3["production_activated"])

    def test_current_m0_core_workflow_is_unchanged(self):
        current = (ROOT / ".github/workflows/hia-current-module-core.yml").read_bytes()
        self.assertEqual(hashlib.sha256(current).hexdigest(), ORIGINAL_CURRENT_WORKFLOW_SHA256)
        self.assertNotIn(b"generation_mcp", current)
        self.assertIn(b"--pair config/hia-source-pair.json", current)

    def test_source_or_catalog_substitution_is_refused(self):
        for old, new in ((M3_RUNTIME, "e"*40), (M3_CORE, ACTIVE_CORE),
                         (ORIGINAL_PAIR_SHA256, "0"*64)):
            with self.subTest(old=old):
                changed = self.raw.replace(old.encode(), new.encode())
                self.assertNotEqual(changed, self.raw)
                with self.assertRaises(ValueError):
                    original_workflow(changed)

    def test_original_budget_and_observer_mutations_are_refused(self):
        for old, new in (("timeout-minutes: 60", "timeout-minutes: 61"),
                         ("--interrupt-after-native", "--skip-interruption"),
                         ("--observe-default-worker", "--skip-default-worker"),
                         ("--expected-word-object-sha256", "--skip-word-object-sha256")):
            self.assertIn(old.encode(), self.raw)
            with self.subTest(old=old), self.assertRaises(ValueError):
                original_workflow(self.raw.replace(old.encode(), new.encode(), 1))

    def test_prerequisite_and_recovery_steps_cannot_be_removed(self):
        text = self.raw.decode()
        for marker in ("id: catalog", "id: generation_interrupt",
                       "id: generation_build", "id: generation_objects", "id: generation_mcp",
                       "id: generation_core_interrupt", "id: generation_core_build",
                       "id: generation_core_controls", "id: generation_core_worker",
                       "id: generation_core_objects", "id: generation_core_mcp"):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                original_workflow(text.replace(marker, "id: absent", 1).encode())

    def test_automatic_and_current_pair_relabeling_is_refused(self):
        text = self.raw.decode()
        for before, after in (("workflow_dispatch:", "push:"),
                              ("scope=independent retained d0be M3 native Core source pair; not current Core826 qualification",
                               "scope=current unified product qualified")):
            with self.subTest(before=before), self.assertRaises(ValueError):
                original_workflow(text.replace(before, after, 1).encode())

if __name__ == "__main__":
    unittest.main()
