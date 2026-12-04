"""Full original YAML bytes and all prior source controls remain independent."""
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[2]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


w=load("transport_workflow",ROOT/".github/scripts/hia_native_collector_workflow.py")
ci=load("transport_workflow_current_admission",ROOT/".github/scripts/hia_current_native_ci.py")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.runtime=(ROOT/ci.CURRENT_WRAPPER).read_bytes()
        self.shard=(ROOT/ci.CURRENT_SHARD).read_bytes()

    def test_whole_runtime_and_nested_original_bytes_are_exactly_recovered(self):
        original,_selection=w.regular_materializer_original((ROOT/ci.ORIGINAL_WORKFLOW).read_bytes())
        restored=w.transform("runtime",self.runtime,inverse=True)
        jobs=restored[restored.index(b"jobs:\n"):].replace(ci.SELECTED_HEAD.encode(),ci.ORIGINAL_HEAD.encode())
        self.assertEqual(jobs,original[original.index(b"jobs:\n"):])
        self.assertEqual(hashlib.sha256(jobs).hexdigest(),ci.ORIGINAL_JOBS_PIN)
        self.assertEqual(w.transform("shard",self.shard,inverse=True),(ROOT/ci.ORIGINAL_SHARD).read_bytes())
        self.assertEqual(w.transform("runtime",restored),self.runtime)
        self.assertEqual(w.transform("shard",(ROOT/ci.ORIGINAL_SHARD).read_bytes()),self.shard)
        self.assertEqual(ci.validate_original_wrapper(ROOT,ROOT)["complete_upstream_artifacts_still_required"],12)

    def test_original_900_seconds_cannot_be_increased(self):
        changed=self.runtime.replace(b"timeout-minutes: 15",b"timeout-minutes: 16",1)
        self.assertNotEqual(changed,self.runtime)
        with self.assertRaises(ValueError):w.transform("runtime",changed,inverse=True)

    def test_original_45_minute_groups_cannot_be_increased(self):
        changed=self.shard.replace(b"timeout-minutes: 45",b"timeout-minutes: 60",1)
        self.assertNotEqual(changed,self.shard)
        with self.assertRaises(ValueError):w.transform("shard",changed,inverse=True)

    def test_original_collect_and_original_prepare_are_both_retained(self):
        for command in (b"hia_native_pipeline.py collect",b"hia_native_rust_pipeline.py prepare"):
            self.assertIn(command,self.runtime)
            changed=self.runtime.replace(command,b"true # skipped",1)
            with self.assertRaises(ValueError):w.transform("runtime",changed,inverse=True)

    def test_original_group_command_and_all_recipe_arguments_cannot_change(self):
        for token in (b"hia_native_rust_pipeline.py shard",b"--native-sha256",b"--group",b"--rustc"):
            changed=self.shard.replace(token,b"--not-reviewed",1)
            self.assertNotEqual(changed,self.shard)
            with self.assertRaises(ValueError):w.transform("shard",changed,inverse=True)

    def test_no_changed_retention_hidden_file_or_failure_permission_is_erased(self):
        for before,after in ((b"retention-days: 14",b"retention-days: 1"),
                             (b"include-hidden-files: true",b"include-hidden-files: false"),
                             (b"if-no-files-found: error",b"if-no-files-found: warn")):
            changed=self.runtime.replace(before,after,1)
            self.assertNotEqual(changed,self.runtime)
            with self.assertRaises(ValueError):w.transform("runtime",changed,inverse=True)
        changed=self.runtime.replace(b"        id: transport\n",b"        id: transport\n        continue-on-error: true\n",1)
        with self.assertRaises(ValueError):w.transform("runtime",changed,inverse=True)

    def test_each_of_eight_groups_requires_exact_transport_SHA(self):
        token=b"      native-transport-sha256: ${{ needs.native_collect.outputs.transport_sha256 }}\n"
        self.assertEqual(self.runtime.count(token),8)
        with self.assertRaises(ValueError):w.transform("runtime",self.runtime.replace(token,b"",1),inverse=True)

    def test_omitted_original_build_or_partition_download_is_refused(self):
        for token in (b"hia-native-build-",b"hia-native-shard-",b"merge-multiple: false"):
            changed=self.shard.replace(token,b"omitted-backing-",1)
            self.assertNotEqual(changed,self.shard)
            with self.assertRaises(ValueError):w.transform("shard",changed,inverse=True)

    def test_extra_or_duplicate_transport_steps_are_not_normalized(self):
        marker=b"      - name: Restore every original evidence byte and mode before unchanged admission\n"
        changed=self.shard.replace(marker,marker+marker,1)
        with self.assertRaises(ValueError):w.transform("shard",changed,inverse=True)

    def test_source_parameters_and_original_compiler_remain_exact(self):
        for before,after in ((ci.ORIGINAL_COMPILER.encode(),b"0"*40),
                             (ci.SELECTED_HEAD.encode(),b"main")):
            with self.assertRaises(ValueError):w.transform("runtime",self.runtime.replace(before,after,1),inverse=True)

    def test_admission_refuses_changed_transport_derivation_before_execution(self):
        actual=ci.read_file
        def changed(path,*args,**kwargs):
            pin,raw=actual(path,*args,**kwargs)
            if Path(path).name=="hia_native_collector_workflow.py":
                pin={**pin,"sha256":"0"*64}
            return pin,raw
        with mock.patch.object(ci,"read_file",side_effect=changed),self.assertRaises(ValueError):
            ci.validate_original_wrapper(ROOT,ROOT)

    def test_admission_refuses_changed_new_nested_wrapper_without_changing_old_file(self):
        actual=ci.read_file
        def changed(path,*args,**kwargs):
            pin,raw=actual(path,*args,**kwargs)
            if Path(path).name=="hia-current-native-original-shard.yml":
                raw=raw.replace(b"timeout-minutes: 45",b"timeout-minutes: 46",1)
            return pin,raw
        with mock.patch.object(ci,"read_file",side_effect=changed),self.assertRaises(ValueError):
            ci.validate_original_wrapper(ROOT,ROOT)


if __name__=="__main__":
    unittest.main()
