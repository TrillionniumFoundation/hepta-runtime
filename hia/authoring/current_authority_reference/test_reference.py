#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Refusal controls for actual original-reference input and output custody."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("current_authority_reference_controls", Path(__file__).with_name("qualify_reference.py"))
AUTHOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTHOR)


class OriginalReferenceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="current-original-reference-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, path, raw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def replay(self):
        raw = b'{"context":1,"code":0,"output_hex":"","binding":null}\n'
        result = {"pid": 101, "ppid": 100, "pgid": 101, "status": "PASS", "rows": 1,
                  "output_sha256": AUTHOR.pin(raw)["sha256"], "native_cases_added_by_replay": 0,
                  "original_middleware_executed": True, "paired_rust_random_owner_generator": False,
                  "optional_http_startup_qualified": False, "current_http_listener_qualified": False,
                  "concurrent_session_binding_qualified": False, "whole_runtime_replaced": False,
                  "original_resolve_calls": 1, "actual_router_dispatch_calls": 1}
        receipt = {"pid": 101, "parent_pid": 100, "pgid": 101}
        self.write(self.root / "native/expected-original.jsonl", raw)
        self.write(self.root / "processes/original-replay.stdout", raw)
        self.write(self.root / "processes/original-replay.stderr", AUTHOR.encode(result))
        return raw, result, receipt

    def test_complete_equal_stream_and_actual_process_pass(self):
        raw, _result, receipt = self.replay()
        result = AUTHOR.replay_result(self.root, "original-replay", "native", 1, receipt)
        self.assertEqual(result["output"], AUTHOR.pin(raw))
        self.assertTrue(result["complete_output_bytes_equal"])

    def test_semantically_equal_but_reformatted_output_is_rejected(self):
        raw, result, receipt = self.replay()
        changed = (json.dumps(json.loads(raw), sort_keys=True) + "\n").encode()
        self.assertNotEqual(raw, changed)
        result["output_sha256"] = AUTHOR.pin(changed)["sha256"]
        self.write(self.root / "processes/original-replay.stdout", changed)
        self.write(self.root / "processes/original-replay.stderr", AUTHOR.encode(result))
        with self.assertRaisesRegex(ValueError, "complete unchanged Rust output"):
            AUTHOR.replay_result(self.root, "original-replay", "native", 1, receipt)

    def test_actual_process_attribution_cannot_be_rebound(self):
        _raw, result, receipt = self.replay()
        result["pid"] += 1
        self.write(self.root / "processes/original-replay.stderr", AUTHOR.encode(result))
        with self.assertRaisesRegex(ValueError, "process attribution"):
            AUTHOR.replay_result(self.root, "original-replay", "native", 1, receipt)

    def test_replay_cannot_claim_new_native_cases(self):
        _raw, result, receipt = self.replay()
        result["native_cases_added_by_replay"] = 1
        self.write(self.root / "processes/original-replay.stderr", AUTHOR.encode(result))
        with self.assertRaisesRegex(ValueError, "complete original replay result"):
            AUTHOR.replay_result(self.root, "original-replay", "native", 1, receipt)

    def test_current_middleware_claim_is_refused(self):
        _raw, result, receipt = self.replay()
        result["current_http_listener_qualified"] = True
        self.write(self.root / "processes/original-replay.stderr", AUTHOR.encode(result))
        with self.assertRaisesRegex(ValueError, "overclaims"):
            AUTHOR.replay_result(self.root, "original-replay", "native", 1, receipt)

    def test_router_and_resolver_must_actually_execute(self):
        for field in ("original_resolve_calls", "actual_router_dispatch_calls"):
            with self.subTest(field=field):
                _raw, result, receipt = self.replay()
                result[field] = 0
                self.write(self.root / "processes/original-replay.stderr", AUTHOR.encode(result))
                with self.assertRaisesRegex(ValueError, "resolver/router"):
                    AUTHOR.replay_result(self.root, "original-replay", "native", 1, receipt)

    def test_complete_jsonl_line_termination_is_required(self):
        with self.assertRaisesRegex(ValueError, "complete JSONL"):
            AUTHOR.line_rows(b'{}', 1)

    def test_duplicate_input_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            AUTHOR.line_rows(b'{"code":0,"code":1}\n', 1)

    def test_original_row_inventory_is_exact(self):
        with self.assertRaisesRegex(ValueError, "complete JSONL"):
            AUTHOR.line_rows(b'{}\n{}\n', 1)

    def test_extraction_keeps_the_complete_original_segment(self):
        self.assertEqual(AUTHOR.segment(b"before<start>whole\nbody<stop>after", b"<start>", b"<stop>"), b"<start>whole\nbody")

    def test_ambiguous_extraction_is_refused(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            AUTHOR.segment(b"start start stop", b"start", b"stop")

    def test_reversed_extraction_is_refused(self):
        with self.assertRaisesRegex(ValueError, "order"):
            AUTHOR.segment(b"stop start", b"start", b"stop")

    def test_source_difference_never_promotes_current_middleware(self):
        prefix = AUTHOR.REFERENCE + "/" + AUTHOR.CASE + "/reference/"
        inputs = {}
        for name in AUTHOR.TARGET_FILES:
            raw = b"unchanged complete file\n"
            if name == "src/main.rs":
                raw = (b"#[derive(Clone)]\nstruct HttpAuth {\nold body\n}\n"
                       b"/// Run the MCP server over authenticated Streamable HTTP in every tool mode.\n")
            elif name.endswith("search_jobs.rs"):
                raw = b"pub fn new_owner_id() -> Result<String> {\nfull owner\n}\nfn instance()"
            inputs[prefix + name] = inputs[name] = raw
        inputs["src/main.rs"] = inputs["src/main.rs"].replace(b"old body", b"current selected HIA body")
        result = AUTHOR.compare_source(inputs)
        self.assertFalse(result["current_middleware_equal"])
        self.assertFalse(result["current_rust_replay_qualified"])
        self.assertIn("current selected HIA body", result["segments"]["http_auth"]["complete_diff"])
        self.assertTrue(result["segments"]["owner_generator"]["complete_segment_equal"])
        self.assertFalse(AUTHOR.SCOPE["current_rust_replay_qualified"])

    def test_upstream_member_must_belong_to_its_capture(self):
        report = {"members": {str(self.root.parent / (str(i) + ".json")): {} for i in range(9)}}
        with self.assertRaisesRegex(ValueError, "leaves its capture"):
            AUTHOR.member_evidence(self.root, report)

    def seed(self, *, corrupt=False):
        cache = self.root / "registry"
        stem = "index.crates.io-control"
        archive = b"original immutable archive bytes"
        self.write(cache / "index" / stem / "config.json", b'{"dl":"https://static.crates.io/crates"}\n')
        self.write(cache / "index" / stem / ".cache/fo/ob/foobar", b"opaque actual index bytes")
        self.write(cache / "cache" / stem / "foobar-1.0.0.crate", archive + (b"changed" if corrupt else b""))
        self.write(cache / "cache" / stem / "unused-9.9.9.crate", b"not selected")
        self.write(cache / "config.toml", b"not copied")
        lock = ('version = 4\n[[package]]\nname="foobar"\nversion="1.0.0"\n'
                'source="registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum="' + AUTHOR.pin(archive)["sha256"] + '"\n').encode()
        return cache, lock

    def test_cache_seed_copies_only_locked_archives_and_index_bytes(self):
        cache, lock = self.seed()
        target = self.root / "private-cargo-home/registry"
        report = AUTHOR.seed_registry(cache, target, lock)
        self.assertEqual(list(report["locked_archives"]), ["foobar-1.0.0.crate"])
        self.assertFalse((target / "config.toml").exists())
        self.assertEqual(len(list(target.rglob("*.crate"))), 1)
        self.assertFalse(report["prior_target_or_executable_reused"])

    def test_cached_archive_tamper_is_rejected_before_cargo(self):
        cache, lock = self.seed(corrupt=True)
        with self.assertRaisesRegex(ValueError, "differs from original lock"):
            AUTHOR.seed_registry(cache, self.root / "private-cargo-home/registry", lock)


if __name__ == "__main__":
    unittest.main()
