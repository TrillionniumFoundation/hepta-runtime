"""Declared-domain source controls; synthetic data never authorizes execution."""
from __future__ import annotations
import argparse
import copy
import os
from contextlib import ExitStack
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import author_live_inputs as author
import declared_live_input_contract as contract
from live_input_common import (Capture, absolute, decode, digest, git_blob, git_tree,
    load_module, pin, require, source_snapshot, wire, write_new)
from live_policy_relation import policy_relation
MODELS = {}
MODEL_PINS = {
    "core": {"bytes": 24566, "sha256": "74f8dbe0bd23353fc85150fe0edddb7da683288d6a158fe3c30bd70c876d041b"},
    "legacy": contract.CHECKER_PINS["legacy"], "evidence": contract.CHECKER_PINS["evidence"],
}
def fixture_domain():
    return {"schema": contract.DOMAIN_SCHEMA, "profile": contract.DOMAIN_PROFILE,
        "source_prefix": contract.SOURCE_PREFIX, "source_files": contract.CORE_FILES,
        "source": {"core": dict(contract.CORE), "catalog": dict(contract.CATALOG),
            "retained_b3": dict(contract.RETAINED_B3),
            "core_snapshot": {"bytes": 100, "sha256": "1" * 64},
            "source_profiles": {name: dict(contract.RUNTIME) for name in contract.ROLES}},
        "evidence": {name: {"schema": pair[0], "profile": pair[1],
                           "producer": dict(contract.RUNTIME)}
                     for name, pair in contract.REPORTS.items()}}
def fixture_reports(domain):
    reports = {name: SimpleNamespace(raw=wire({"schema": row["schema"], "profile": row["profile"],
                                             "fixture_only": True}))
               for name, row in domain["evidence"].items()}
    components = {name: {"producer": dict(domain["evidence"][name]["producer"]),
                        "report": {"path": "/fixture/" + name + ".json", **pin(value.raw)}}
                  for name, value in reports.items()}
    return reports, components
def fixture_plan(domain):
    domain_raw = wire(domain)
    _, components = fixture_reports(domain)
    def external(name, raw=b"data"):
        return {"path": "/fixture/" + name, **pin(raw)}
    return {"schema": "hepta.hia.native-read-declared-live-inputs-plan.v1",
        "helper_core": {"git": dict(contract.CORE), "files": contract.CORE_FILES,
                       "bytes": contract.CORE_BYTES, "root": "/fixture/Core",
                       "rows": external("core-rows.json")},
        "runtime_checker_source": dict(contract.RUNTIME),
        "runtime_checkers": {name: {"path": "/fixture/" + name + ".py", **row}
                             for name, row in contract.CHECKER_PINS.items()},
        "evidence_domain": external("domain.json", domain_raw),
        "capsule": external("capsule.json"), "collection": external("collection.bin"),
        "native_identity": external("identity.json"),
        "retained_b3": {"path": "/fixture/B3.bin", **contract.RETAINED_B3},
        "author_sources": {name: external(name) for name in contract.AUTHOR_FILES},
        "policy": {name: external("policy/" + name, b"" if name.endswith("stderr.log") else b"data")
                   for name in contract.POLICY_FILES},
        "components": components, "output": "/fixture/output",
        "installed_root": "/fixture/installed",
        "authority": {"host": "native-read-ai395", "ssh_target": "ai395",
                      "execution_mode": "operator", "remote_state_dir": "/fixture/jobs",
                      "controller_state_dir": "/fixture/controller", "worker_state_root": "/fixture/state"}}

class LiveInputSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native-read-input-control-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        os.chmod(self.root, 0o700)

    def file(self, name="source", raw=b"original", mode=0o400):
        path = self.root/name
        path.write_bytes(raw); path.chmod(mode)
        return path

    def test_exact_held_bytes_and_pin(self):
        path = self.file()
        with Capture(str(path), pin(b"original"), time.monotonic()+3, mode=0o400) as value:
            self.assertEqual(value.raw, b"original"); value.check()
        with self.assertRaisesRegex(ValueError, "complete pin"):
            Capture(str(path), pin(b"different"), time.monotonic()+3)

    def test_capture_rejects_leaf_replacement(self):
        path = self.file()
        with Capture(str(path), pin(b"original"), time.monotonic()+3) as value:
            replacement = self.file("replacement")
            os.replace(replacement, path)
            with self.assertRaisesRegex(ValueError, "held input changed|original locator changed"):
                value.check()

    def test_fifo_refuses_without_blocking_open(self):
        path = self.root/"fifo"; os.mkfifo(path, 0o600)
        started = time.monotonic()
        with self.assertRaisesRegex(ValueError, "ordinary input"):
            Capture(str(path), pin(b""), started+1)
        self.assertLess(time.monotonic()-started, 1)

    def test_symlink_and_hardlink_refuse(self):
        path = self.file(); link = self.root/"symlink"; link.symlink_to(path)
        with self.assertRaises(OSError):
            Capture(str(link), pin(b"original"), time.monotonic()+3)
        os.link(path, self.root/"hardlink")
        with self.assertRaisesRegex(ValueError, "ordinary input"):
            Capture(str(path), pin(b"original"), time.monotonic()+3)

    def test_limits_modes_and_expired_deadline_refuse(self):
        path = self.file()
        for options in ({"maximum": 1}, {"mode": 0o600}):
            with self.assertRaises(ValueError):
                Capture(str(path), pin(b"original"), time.monotonic()+3, **options)
        with self.assertRaisesRegex(ValueError, "deadline"):
            Capture(str(path), pin(b"original"), time.monotonic()-1)

    def test_private_output_is_create_only(self):
        path = self.root/"output"
        result = write_new(path, b"captured")
        self.assertEqual(result["mode"], 0o400)
        with self.assertRaises(FileExistsError):
            write_new(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"captured")

    def test_source_inventory_and_git_relation(self):
        raw=b"complete source\n"; path=self.file("source.py", raw, 0o644)
        rows=[{"path":"source.py", "mode":"100644", "blob":git_blob(raw), "bytes":len(raw)}]
        result=source_snapshot(self.root, rows, git_tree(rows), time.monotonic()+3)
        self.assertEqual(result[0]["sha256"], pin(raw)["sha256"])
        path.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "Git blob/mode"):
            source_snapshot(self.root, rows, git_tree(rows), time.monotonic()+3)
        path.chmod(0o644); self.file("extra")
        with self.assertRaisesRegex(ValueError, "inventory"):
            source_snapshot(self.root, rows, git_tree(rows), time.monotonic()+3)

    def test_source_rows_cannot_escape_or_alias(self):
        for name in ("../outside", "/absolute", "x//y", "x/./y"):
            rows=[{"path":name,"mode":"100644","blob":"1"*40,"bytes":1}]
            with self.assertRaisesRegex(ValueError, "source row"):
                source_snapshot(self.root, rows, "2"*40, time.monotonic()+3)

    def test_canonical_json_and_paths(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            decode(b'{"schema":1,"schema":2}')
        for path in ("/", "/a//b", "/a/../b", "/a\0b", "relative"):
            with self.assertRaises(ValueError): absolute(path)
        self.assertEqual(wire({"b":1,"a":2}), b'{"a":2,"b":1}\n')

    def test_primary_failure_survives_close_failure(self):
        path=self.file(); value=Capture(str(path),pin(b"original"),time.monotonic()+3)
        original=ValueError("original capture failure")
        with patch.object(value,"close",side_effect=OSError("cleanup failed")):
            value.__exit__(ValueError,original,None)
        value.close()
        self.assertIn("cleanup failed", original.__notes__[0])

    def test_explicit_authority_rejects_ambient_routing(self):
        value={"host":"native-read-ai395","ssh_target":"ai395","remote_state_dir":"/private/jobs",
            "execution_mode":"operator","controller_state_dir":"/private/controller","worker_state_root":"/private/store"}
        self.assertEqual(author.closed_authority(value),value)
        for key, replacement in (("ssh_target","other-host"),("execution_mode","isolated")):
            bad=dict(value);bad[key]=replacement
            with self.assertRaises(ValueError):author.closed_authority(bad)

    def test_complete_original_policy_relation_and_mutations(self):
        source=b"synthetic source-only fixture\n"; image=b"fixture-flat"; compiler=b"fixture-B3"; runner=b"fixture-runner"
        objects={}
        def add(name,raw):
            objects[name]=SimpleNamespace(path="/fixture/"+name,raw=raw)
        add("installed-release-ledger.image.bin",image);add("installed-release-ledger.input.bin",source)
        output=image+b"\xa5"*((1<<20)-len(image));add("installed-release-ledger.output.bin",output)
        receipt={"format":"flat-x86-64","status":"returned","abi_status":0,
            "artifact_sha256":pin(compiler)["sha256"],"image_sha256":pin(compiler)["sha256"],
            "source_sha256":pin(source)["sha256"],"input_sha256":pin(source)["sha256"],"input_bytes":len(source),
            "produced_sha256":pin(image)["sha256"],"produced_bytes":len(image),"result_u64":len(image),"core_u32":len(image),
            "source_unchanged":True,"forbidden_compiler_modules_loaded":[],"runner_sha256":pin(runner)["sha256"],
            "output_sha256":pin(output)["sha256"]}
        manifest={"compiler_sha256":pin(compiler)["sha256"],"image_bytes":len(image),
            "image_path":"installed-release-ledger.image.bin","image_sha256":pin(image)["sha256"],
            "schema":"hepta.hia.installed-release-ledger-candidate.v1","source_sha256":pin(source)["sha256"]}
        request={"capacity":1<<20,"format":"flat-x86-64","image":"/fixture/B3","image_sha256":pin(compiler)["sha256"],
            "output":objects["installed-release-ledger.output.bin"].path,"source":objects["installed-release-ledger.input.bin"].path,
            "source_sha256":pin(source)["sha256"],"workspace_fill":0,"workspace_size":1<<20}
        add("build.json",wire({"native_compile_receipt":receipt,"manifest":manifest,"status":"NATIVE_CANDIDATE_BUILT"}))
        add("installed-release-ledger.receipt.json",wire(receipt));add("manifest.json",wire(manifest))
        add("installed-release-ledger.request.json",wire(request));add("installed-release-ledger.stderr.log",b"")
        add("installed-release-ledger.stdout.log",wire({"abi_status":0}))
        args=(SimpleNamespace(raw=source),SimpleNamespace(raw=compiler,path="/fixture/B3"),SimpleNamespace(raw=runner))
        self.assertFalse(policy_relation(objects,*args)["new_compiler_execution"])
        for name, raw in (("installed-release-ledger.output.bin",output[:-1]+b"x"),
                          ("installed-release-ledger.stderr.log",b"unexpected"),
                          ("installed-release-ledger.request.json",wire({**request,"image":"/replacement/B3"}))):
            bad=copy.deepcopy(objects);bad[name].raw=raw
            with self.assertRaises(ValueError):policy_relation(bad,*args)


class DeclaredLiveInputControls(unittest.TestCase):
    def setUp(self):
        self.domain = fixture_domain()
        self.raw = wire(self.domain)
        self.sha = digest(self.raw)
        self.reports, self.components = fixture_reports(self.domain)
        self.plan = fixture_plan(self.domain)

    def decoders(self):
        return (contract.validate_declaration, MODELS["core"]._validate_declared_domain,
                MODELS["runtime"]._nre_decode_declared_domain)

    def test_three_original_protocol_decoders_accept_one_declaration(self):
        for decoder in self.decoders():
            with self.subTest(decoder=decoder.__name__):
                self.assertEqual(decoder(self.raw, self.sha), self.domain)

    def test_independent_pin_cannot_be_rebound_by_subject_or_report(self):
        changed = copy.deepcopy(self.domain)
        changed["source"]["source_profiles"]["artifact"]["tree"] = "f" * 40
        changed_raw = wire(changed)
        for decoder in self.decoders():
            with self.subTest(decoder=decoder.__name__), self.assertRaises(ValueError):
                decoder(changed_raw, self.sha)

    def test_original_protocols_reject_header_only_or_incomplete_domains(self):
        mutations = [
            ("profile", "native-read-word-operator-snapshot-v2"),
            ("source_prefix", "experiments/hia_native_worker_read_core826_v1/"),
            ("source_files", True), ("evidence", {}),
        ]
        for key, value in mutations:
            changed = copy.deepcopy(self.domain); changed[key] = value
            raw = wire(changed)
            for decoder in self.decoders():
                with self.subTest(field=key, decoder=decoder.__name__), self.assertRaises(ValueError):
                    decoder(raw, digest(raw))

    def test_canonical_closed_declaration_and_duplicate_keys_are_required(self):
        for raw in (self.raw + b"\n", self.raw.replace(b'"profile":', b'"profile":"extra","profile":', 1)):
            for decoder in self.decoders():
                with self.subTest(decoder=decoder.__name__, raw=raw[:32]), self.assertRaises(ValueError):
                    decoder(raw, digest(raw))
        changed = copy.deepcopy(self.domain); changed["ambient"] = True
        raw = wire(changed)
        for decoder in self.decoders():
            with self.subTest(decoder=decoder.__name__), self.assertRaises(ValueError):
                decoder(raw, digest(raw))

    def test_current_pair_requires_the_complete_core_catalog_and_b3(self):
        mutations = [
            ("core", {"commit": "82624c4070a947982595e49b49d1a428675f6dd0",
                      "tree": "d1ad8a28295df6368492e01a6e08bb251c6fe998"}),
            ("catalog", {"bytes": 451842, "sha256": "6762588b7fc910a444726ec6fe83855372ae4983ab1ddc14f53d67791d91af7b"}),
            ("retained_b3", {"bytes": 628108, "sha256": "0" * 64}),
        ]
        for key, value in mutations:
            changed = copy.deepcopy(self.domain); changed["source"][key] = value
            raw = wire(changed)
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "business source tuple"):
                contract.validate_declaration(raw, digest(raw))

    def test_declared_producer_and_report_protocols_are_closed(self):
        for mutate in (
            lambda d: d["source"]["source_profiles"].pop("store"),
            lambda d: d["source"]["source_profiles"]["artifact"].update(tree="bad"),
            lambda d: d["evidence"]["capsule"].update(schema="unreviewed"),
            lambda d: d["evidence"]["ordinary_read"].update(profile="unreviewed"),
            lambda d: d["evidence"]["installation"].update(extra=True),
        ):
            changed = copy.deepcopy(self.domain); mutate(changed); raw = wire(changed)
            for decoder in self.decoders():
                with self.subTest(decoder=decoder.__name__), self.assertRaises(ValueError):
                    decoder(raw, digest(raw))

    def test_only_complete_independently_selected_components_are_admitted(self):
        author.validate_component_selection(self.components, self.domain)
        for name in self.components:
            changed = copy.deepcopy(self.components); del changed[name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                author.validate_component_selection(changed, self.domain)
            changed = copy.deepcopy(self.components)
            changed[name]["producer"]["tree"] = "f" * 40
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "component source"):
                author.validate_component_selection(changed, self.domain)

    def test_component_bytes_are_bound_before_report_metadata_is_used(self):
        subject = {"source": self.domain["source"]}
        author.validate_business_source(subject, self.reports, self.components, self.domain)
        for name in self.reports:
            reports = copy.deepcopy(self.reports); reports[name].raw += b"\n"
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "original report"):
                author.validate_business_source(subject, reports, self.components, self.domain)

    def test_partial_or_mixed_business_domains_refuse(self):
        for field in self.domain["source"]:
            subject = {"source": copy.deepcopy(self.domain["source"])}
            subject["source"].pop(field)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "business source tuple"):
                author.validate_business_source(subject, self.reports, self.components, self.domain)
        subject = {"source": copy.deepcopy(self.domain["source"])}
        subject["source"]["source_profiles"]["store"]["tree"] = "f" * 40
        with self.assertRaisesRegex(ValueError, "business source tuple"):
            author.validate_business_source(subject, self.reports, self.components, self.domain)

    def test_plan_has_no_implicit_legacy_or_ambient_domain(self):
        author.validate_plan_source(self.plan)
        for mutate in (
            lambda p: p.pop("evidence_domain"),
            lambda p: p.update(schema="hepta.hia.native-read-live-inputs-plan.v1"),
            lambda p: p.update(ambient_domain=self.domain),
            lambda p: p["evidence_domain"].update(path="relative"),
        ):
            changed = copy.deepcopy(self.plan); mutate(changed)
            with self.assertRaises(ValueError):
                author.validate_plan_source(changed)

    def test_helper_core_and_runtime_selections_cannot_mix(self):
        for mutate in (
            lambda p: p["helper_core"].update(files=4710),
            lambda p: p["helper_core"].update(bytes=145243434),
            lambda p: p["helper_core"].update(files=True),
            lambda p: p["helper_core"]["git"].update(tree="f" * 40),
            lambda p: p["runtime_checker_source"].update(commit="f" * 40),
        ):
            changed = copy.deepcopy(self.plan); mutate(changed)
            with self.assertRaises(ValueError):
                author.validate_plan_source(changed)

    def test_every_checker_and_author_source_is_required(self):
        for name in contract.CHECKER_PINS:
            changed = copy.deepcopy(self.plan)
            changed["runtime_checkers"][name]["sha256"] = "f" * 64
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "data-checker"):
                author.validate_plan_source(changed)
        for name in contract.AUTHOR_FILES:
            changed = copy.deepcopy(self.plan); del changed["author_sources"][name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                author.validate_plan_source(changed)

    def test_component_extent_and_original_policy_closure_are_finite(self):
        for value in (True, 0, (4 << 20) + 1):
            changed = copy.deepcopy(self.components); changed["capsule"]["report"]["bytes"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                author.validate_component_selection(changed, self.domain)
        changed = copy.deepcopy(self.plan); del changed["policy"]["installed-release-ledger.output.bin"]
        with self.assertRaises(ValueError):
            author.validate_plan_source(changed)

    def test_configuration_selects_existing_v3_domain_without_legacy_fallback(self):
        output = Path("/fixture/live-output")
        payload = copy.deepcopy(self.plan)
        payload["authority"].update(worker_state_root=str(output/"seed"/"state"),
                                    remote_state_dir=str(output/"remote-state"))
        subject = {"identity": {"schema_sha256": "1"*64, "request_sha256": "2"*64,
                               "backend_sha256": "3"*64, "catalog_sha256": contract.CATALOG["sha256"]},
                   "installation": {"root": "/fixture/installed"}}
        def captured(name, raw=b"source"):
            return SimpleNamespace(path="/fixture/"+name, raw=raw)
        domain = captured("domain.json", self.raw)
        modules = {name: captured(name.replace(".", "/")+".py") for name in author.MODULES}
        raw, ledger, profile, runtime, authority = author.make_configuration(
            output, payload, subject, captured("helper.py"), modules,
            captured("policy.bin"), captured("policy.hepta"), [domain], domain)
        expected = {"path": domain.path, "sha256": self.sha}
        self.assertEqual(ledger["schema"], "hepta.hia.installed-release-ledger-helper-config.v3")
        self.assertEqual(ledger["evidence_domain"], expected)
        self.assertEqual(profile["selection"]["evidence_domain"], expected)
        self.assertEqual(profile["selection"]["profile"], contract.PROFILE)
        self.assertEqual(runtime["hia_native_read"], profile)
        self.assertEqual(profile["selection"]["subject"]["sha256"], digest(raw))
        self.assertEqual(profile["selection"]["ledger"]["sha256"], digest(wire(ledger)))
        self.assertFalse(runtime["hosts"][authority["host"]]["allow_detached_fallback"])
        self.assertEqual(profile["limits"], author.LIMITS)
        self.assertEqual((author.LIMITS["native_process_seconds"], author.LIMITS["wall_seconds"],
                          author.LIMITS["cleanup_seconds"]), (3, 20, 3))

    def test_subject_cannot_supply_its_own_domain_pin(self):
        changed = copy.deepcopy(self.domain)
        changed["source"]["source_profiles"]["request"]["tree"] = "f" * 40
        with self.assertRaisesRegex(ValueError, "independently pinned"):
            author.construct_subject(None, None, None, None, None, None, None,
                                     wire(changed), self.sha)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--model-inputs", required=True)
    parser.add_argument("--model-inputs-sha256", required=True)
    parser.add_argument("--model-inputs-bytes", required=True, type=int)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    deadline = time.monotonic()+20
    captures = []
    with ExitStack() as opened:
        def capture(row, maximum):
            value = opened.enter_context(Capture(row["path"],
                {key: row[key] for key in ("bytes", "sha256")}, deadline, maximum=maximum))
            captures.append(value)
            return value
        source = capture({"path": args.model_inputs, "bytes": args.model_inputs_bytes,
                          "sha256": args.model_inputs_sha256}, 16384)
        inputs = decode(source.raw)
        contract.closed(inputs, ("schema", "core", "runtime", "sources"), "protocol model inputs")
        require(wire(inputs) == source.raw and inputs["schema"] == "hepta.declared-live-input-control-models.v1"
                and inputs["core"] == contract.CORE and inputs["runtime"] == contract.RUNTIME,
                "original protocol model source pair differs")
        contract.closed(inputs["sources"], MODEL_PINS, "protocol model source closure")
        models = {}
        for name, expected in MODEL_PINS.items():
            row = inputs["sources"][name]
            require(contract.pin_row(row, 1 << 20, external=True) == expected,
                    "complete original protocol model differs")
            models[name] = capture(row, 1 << 20)
        MODELS["core"] = load_module("_declared_live_core_model", models["core"])
        MODELS["runtime"] = load_module("_declared_live_runtime_model", models["legacy"])
        evidence = models["evidence"]
        exec(compile(evidence.raw, evidence.path, "exec", dont_inherit=True, optimize=0),
             MODELS["runtime"].__dict__)
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
        for value in captures:
            value.check()
        report = {"schema": "hepta.native-read-declared-live-input-source-controls.v1",
            "passed": result.wasSuccessful() and not result.skipped,
            "tests_run": result.testsRun, "failures": len(result.failures),
            "errors": len(result.errors), "skips": len(result.skipped),
            "model_sources": {name: value.row() for name, value in models.items()},
            "native_executed": False, "manager_or_lease_authority": False,
            "whole_worker_qualified": False}
        write_new(args.output, wire(report), 0o600)
    print(wire(report).decode(), end="")
    raise SystemExit(0 if report["passed"] else 1)

if __name__ == "__main__":
    main()
