"""Pure release gate data controls. No Runtime, root helper or native image runs."""
import argparse,copy,sys,unittest
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).absolute().parent))
import live_read_protocol as p
import live_read_transport as transport
import live_read_release_gate as gate
import live_read_release_fixtures as fixtures
FIXTURES=None
OPERATOR_FIXTURES=None
class OriginalRelease(unittest.TestCase):
    def material(self):return fixtures.fixture(FIXTURES)
    def test_exact_artifact_plus_two_feature_golden_shapes(self):
        report,members=gate.admit(self.material())
        self.assertTrue(report["both_feature_digest_equality_golden"])
        self.assertFalse(report["whole_release_qualified"] or report["live_qualified"])
        self.assertEqual(set(members),set(gate.BINARIES)|{"build.json","source-before.json"})
        material=self.material()
        # Exact observed Actions header shape, with deliberately synthetic PASS data.
        material["ci_log"]=material["ci_log"].replace(b"##[group]Run umask 022\n",b"##[group]Run umask 022\n\x1b[36;1mumask 022\x1b[0m\n")
        material["ci_log"]=material["ci_log"].replace(b"##[endgroup]",
          b" shell: /usr/bin/bash -e {0}\nenv:\n  CARGO_INCREMENTAL: 0\n  CARGO_BUILD_JOBS: 1\n##[endgroup]")
        material["ci_log"]=material["ci_log"].replace(b"2 tests run: 2 passed",b"2 tests run: 2 passed, 46 skipped")
        actual,_=gate.admit(material)
        self.assertEqual(actual["goldens"]["all-features"]["summary"],{"tests_run":2,"passed":2,"skipped":46})
    def operator_sources(self):
        return {name:(OPERATOR_FIXTURES/(name+".txt")).read_bytes()
                for name in ("builder","release_workflow")}
    def test_reviewed_operator_pair_keeps_original_artifact_gate(self):
        material=fixtures.fixture(FIXTURES,source_overrides=self.operator_sources())
        report,members=gate.admit(material)
        self.assertTrue(report["both_feature_digest_equality_golden"])
        self.assertFalse(report["whole_release_qualified"] or report["live_qualified"])
        self.assertEqual(set(members),set(gate.BINARIES)|{"build.json","source-before.json"})
        for name,raw in self.operator_sources().items():
            self.assertEqual(report["original_materials"][name],p.pin(raw))
        for feature in ("all-features","no-default-features"):
            self.assertEqual(report["goldens"][feature]["summary"],
                             {"tests_run":2,"passed":2,"skipped":0})
    def test_rebound_mixed_or_unreviewed_operator_sources_refuse(self):
        reviewed=self.operator_sources()
        for name in reviewed:
            # Rebuild the complete synthetic source tree, build and artifact
            # around each change: refusal must not rely on a stale file pin.
            with self.subTest(kind="mixed",name=name),self.assertRaises(p.Refusal):
                gate.admit(fixtures.fixture(FIXTURES,source_overrides={name:reviewed[name]}))
            changed={**reviewed,name:reviewed[name]+b"\n# unreviewed source change\n"}
            with self.subTest(kind="unreviewed",name=name),self.assertRaises(p.Refusal):
                gate.admit(fixtures.fixture(FIXTURES,source_overrides=changed))
    def test_filtered_or_extra_nextest_arguments_refuse(self):
        for extra in ("-E 'test(golden)'","-p selected","golden","--run-ignored all","; true"):
            material=self.material()
            material["ci_log"]=material["ci_log"].replace(b"--no-fail-fast",b"--no-fail-fast "+extra.encode())
            with self.subTest(extra=extra),self.assertRaises(p.Refusal):gate.admit(material)
    def test_summary_failure_partial_and_inventory_mismatch_refuse(self):
        for summary in (b"3 tests run: 2 passed, 1 failed",b"3 tests run: 2 passed, 1 cancelled",
                        b"3 tests run: 2 passed, 1 timed out",b"3 tests run: 3 passed",
                        b"1 tests run: 1 passed",b"2 tests run: 2 passed, 0 failed"):
            material=self.material()
            material["ci_log"]=material["ci_log"].replace(b"2 tests run: 2 passed",summary)
            with self.subTest(summary=summary),self.assertRaises(p.Refusal):gate.admit(material)
        material=self.material()
        material["ci_log"]=material["ci_log"].replace(b"Summary [",b"FAIL [0.01s] fixture::foreign_failure\nSummary [")
        with self.assertRaises(p.Refusal):gate.admit(material)
        material=self.material()
        material["ci_log"]=material["ci_log"].replace(b"Summary [0.010s] 2 tests run: 2 passed",
          b"Summary [0.010s] 2 tests run: 2 passed\nSummary [0.010s] 2 tests run: 2 passed")
        with self.assertRaises(p.Refusal):gate.admit(material)
    def test_release_all_features_never_substitutes_no_default(self):
        material=self.material()
        material["ci_log"]=material["ci_log"].split(b"##[group]Run umask 022\ncargo nextest run --locked --all-targets --no-default-features")[0]
        with self.assertRaises(p.Refusal):gate.admit(material)
    def test_merge_other_head_and_attempt_cannot_transfer(self):
        for key,field,value in (("ci_job","name","Rust prospective-merge validation"),
                                ("ci_job","head_sha","f"*40),("release_job","run_attempt",2),
                                ("release_run","head_sha","e"*40)):
            material=self.material();row=p.decode(material[key]);row[field]=value;material[key]=p.wire(row)
            with self.subTest(key=key,field=field),self.assertRaises(p.Refusal):gate.admit(material)
    def test_cancelled_or_late_job_and_step_refuse(self):
        for key,field,value in (("release_job","conclusion","cancelled"),
                                ("release_job","completed_at","2026-12-21T01:30:01Z"),
                                ("ci_job","status","in_progress")):
            material=self.material();row=p.decode(material[key]);row[field]=value;material[key]=p.wire(row)
            with self.subTest(key=key,field=field),self.assertRaises(p.Refusal):gate.admit(material)
        material=self.material();job=p.decode(material["ci_job"]);job["steps"][-1]["conclusion"]="skipped";material["ci_job"]=p.wire(job)
        with self.assertRaises(p.Refusal):gate.admit(material)
    def test_exact_complete_archive_and_cargo_relations(self):
        for change in (lambda b:b["cargo_output_observations"]["hepta-runtime"].update(private_copy_links=2),
                       lambda b:b["files"]["hepta-runtime"].update(mode="0644"),
                       lambda b:b["jobctl_argument_refusal"].update(returncode=0),
                       lambda b:b.update(whole_release_qualified=True),
                       lambda b:b["source"]["catalog"].update(bytes=1)):
            material=self.material();fixtures.edit_build(material,change)
            with self.subTest(change=change),self.assertRaises(p.Refusal):gate.admit(material)
    def test_binary_member_and_api_pin_both_matter(self):
        material=self.material();material["archive"]+=b"unbound"
        with self.assertRaises(p.Refusal):gate.admit(material)
        material=self.material();members=gate.archive_members(material["archive"]);members["hepta-runtime"]+=b"changed"
        material["archive"]=fixtures.zip_members(members)
        meta=p.decode(material["artifact"]);meta.update(size_in_bytes=len(material["archive"]),digest="sha256:"+p.sha(material["archive"]))
        material["artifact"]=p.wire(meta)
        with self.assertRaises(p.Refusal):gate.admit(material)
    def test_golden_name_without_pass_or_command_is_not_evidence(self):
        for old,new in ((b"PASS [",b"FAIL ["),(b"--retries 0",b"--retries 1"),
                        (b"Summary [",b"partial ["),(b"SOURCE_HEAD_SHA=",b"EXPECTED_HEAD_SHA=")):
            material=self.material();material["ci_log"]=material["ci_log"].replace(old,new)
            with self.subTest(old=old),self.assertRaises(p.Refusal):gate.admit(material)
    def test_complete_original_log_line_is_required(self):
        for key in ("ci_log","release_log"):
            material=self.material();self.assertTrue(material[key].endswith(b"\n"))
            material[key]=material[key][:-1]
            with self.subTest(key=key),self.assertRaises(p.Refusal):gate.admit(material)
    def test_reviewed_source_material_changes_refuse(self):
        for name in ("builder","release_workflow","ci_workflow","start_test","manager_test","success_contract","cargo_lock"):
            material=self.material();material[name]+=b"\n"
            with self.subTest(name=name),self.assertRaises(p.Refusal):gate.admit(material)

CURRENT_FIXTURES=None
CURRENT_SOURCE_NAMES=("builder","release_workflow","ci_workflow","start_test","manager_test","success_contract")
class CurrentReleaseSources(unittest.TestCase):
    def sources(self,root):
        return {name:(Path(root)/(name+".txt")).read_bytes() for name in CURRENT_SOURCE_NAMES}
    def material(self,sources=None):
        import tempfile
        source=self.sources(CURRENT_FIXTURES) if sources is None else sources
        self.assertEqual(set(source),set(CURRENT_SOURCE_NAMES))
        with tempfile.TemporaryDirectory(prefix="release-source-fixture-") as temporary:
            root=Path(temporary)
            for name,raw in source.items():(root/(name+".txt")).write_bytes(raw)
            return fixtures.fixture(root)
    def test_current_complete_tuple_retains_original_admission(self):
        material=self.material()
        report,members=gate.admit(material)
        self.assertTrue(report["both_feature_digest_equality_golden"])
        self.assertFalse(report["whole_release_qualified"] or report["live_qualified"])
        self.assertEqual(set(members),set(gate.BINARIES)|{"build.json","source-before.json"})
        for name in CURRENT_SOURCE_NAMES:
            self.assertEqual(report["original_materials"][name],p.pin(material[name]))
        for feature in ("all-features","no-default-features"):
            self.assertEqual(report["goldens"][feature]["summary"],
                             {"tests_run":2,"passed":2,"skipped":0})
    def test_every_known_source_mixture_requires_one_complete_review(self):
        import itertools
        original=self.sources(FIXTURES)
        operator={**original,**{name:(OPERATOR_FIXTURES/(name+".txt")).read_bytes()
                               for name in ("builder","release_workflow")}}
        current=self.sources(CURRENT_FIXTURES)
        profiles=(original,operator,current)
        choices=[tuple(dict.fromkeys(profile[name] for profile in profiles))
                 for name in CURRENT_SOURCE_NAMES]
        self.assertEqual([len(items) for items in choices],[2,3,2,2,1,1])
        accepted=refused=0
        for combination in itertools.product(*choices):
            source=dict(zip(CURRENT_SOURCE_NAMES,combination))
            reviewed=any(source==profile for profile in profiles)
            with self.subTest(pins={key:p.sha(raw) for key,raw in source.items()}):
                if reviewed:
                    report,_=gate.admit(self.material(source))
                    self.assertFalse(report["whole_release_qualified"] or report["live_qualified"])
                    accepted+=1
                else:
                    with self.assertRaises(p.Refusal):gate.admit(self.material(source))
                    refused+=1
        self.assertEqual((accepted,refused),(3,21))
    def test_every_rebound_unreviewed_current_source_refuses(self):
        current=self.sources(CURRENT_FIXTURES)
        for name in CURRENT_SOURCE_NAMES:
            changed={**current,name:current[name]+b"\n# unreviewed source change\n"}
            with self.subTest(name=name),self.assertRaises(p.Refusal):
                gate.admit(self.material(changed))
    def test_current_sources_require_original_successful_unfiltered_evidence(self):
        for key,field,value in (("ci_job","conclusion","failure"),
                                ("release_job","run_attempt",2),
                                ("ci_job","head_sha","f"*40)):
            material=self.material()
            row=p.decode(material[key]);row[field]=value;material[key]=p.wire(row)
            with self.subTest(key=key,field=field),self.assertRaises(p.Refusal):gate.admit(material)
        material=self.material()
        material["ci_log"]=material["ci_log"].replace(b"--retries 0",b"--retries 1")
        with self.assertRaises(p.Refusal):gate.admit(material)

def main():
    global FIXTURES,OPERATOR_FIXTURES,CURRENT_FIXTURES
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument("--fixtures",required=True);parser.add_argument("--output",required=True)
    parser.add_argument("--operator-fixtures",default=str(Path(__file__).absolute().parent/"release-operator-fixtures"))
    parser.add_argument("--current-fixtures",default=str(Path(__file__).absolute().parent/"release-selected-fixtures"))
    args=parser.parse_args();FIXTURES=Path(args.fixtures);OPERATOR_FIXTURES=Path(args.operator_fixtures);CURRENT_FIXTURES=Path(args.current_fixtures)
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    report={"schema":"hepta.native-read-release-gate-source-controls.v1","passed":result.wasSuccessful() and not result.skipped,
      "tests_run":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),"skips":len(result.skipped),
      "native_target_entries":0,"runtime_binary_executed":False,"jobctl_executed":False,"live_qualified":False,
      "fixtures":"synthetic GHA/artifact wire with exact reviewed source; never execution authority"}
    transport.save(args.output,p.wire(report,True));print(p.wire(report,True).decode(),end="")
    raise SystemExit(0 if report["passed"] else 1)
if __name__=="__main__":main()
