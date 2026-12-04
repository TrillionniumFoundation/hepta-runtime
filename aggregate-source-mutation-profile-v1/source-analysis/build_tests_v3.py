from pathlib import Path
import json,hashlib
root=Path(__file__).resolve().parent
p=root/"candidate/.github/scripts/test_hia_native_aggregate_mutation_profile.py"
old=p.read_text();s=old;edits=[]
def edit(a,b):
 global s
 assert s.count(a)==1,a[:100]
 s=s.replace(a,b);edits.append({"before":a,"after":b})
spec=json.loads((root/"source-inputs.json").read_bytes())
pins={name:row["pin"] for name,row in spec["data"].items()}
edit("import ast\n","import ast\nimport contextlib\nimport io\n")
a='DATA = Path(os.environ["AGGREGATE_EPOCH_DATA"]).resolve(strict=True)\nEVIDENCE = Path(os.environ["AGGREGATE_EPOCH_EVIDENCE"]).resolve(strict=True)'
b='DATA = Path(os.environ.get("AGGREGATE_EPOCH_DATA", str(Path(__file__).resolve().parents[2]))).resolve(strict=True)\n_TEMP_EVIDENCE = None if "AGGREGATE_EPOCH_EVIDENCE" in os.environ else tempfile.TemporaryDirectory(prefix="aggregate-epoch-source-controls-")\nEVIDENCE = Path(os.environ.get("AGGREGATE_EPOCH_EVIDENCE", _TEMP_EVIDENCE.name if _TEMP_EVIDENCE else "")).resolve(strict=True)\nSOURCE_PINS = '+repr(pins)
edit(a,b)
edit('        manifest = json.loads((DATA / "manifest.json").read_bytes())\n',
 '        manifest = SOURCE_PINS\n        if (DATA / "manifest.json").exists():\n            self.assertEqual(json.loads((DATA / "manifest.json").read_bytes()), manifest)\n')
edit('(pipeline, "scripts/hia_native_rust_pipeline.py", ("collect",)))',
     '(pipeline, "scripts/hia_native_rust_pipeline.py", ("collect", "main")))')
edit('report = {"status": "PASS", "phase": "complete", "checks": []}',
     'report = {"status": "PASS", "phase": "complete", "checks": [],\n            "original_rust_comparisons": {"synthetic": {"test_only": True}}}')
edit('            (self.output / "result.json").write_bytes(p.encoded(report))\n',
 '''            (self.output / "result.json").write_bytes(p.encoded(report))
            def complete_main():
                sys.stdout.write(p.control_stdout(report).decode("utf-8"))
                return 0
            status, _destination = p.capture_original_main(complete_main, self.output)
            self.assertEqual(status, 0)
            captured, captured_meta = p.read_captured(self.output, report)
''')
edit('"arguments": arguments, "original_result": p.pin(p.encoded(report)),',
     '"arguments": arguments, "original_result": p.pin(p.encoded(report)),\n                "original_stdout": p.pin(captured), "original_stdout_capture": p.pin(captured_meta),')
new=r'''

class CaptureAndDispatcherControls(Fixture):
    def publication(self, destination):
        binding = object.__new__(p.Binding)
        binding.active = False
        binding.finished = True
        binding.published = False
        binding.first_error = None
        binding.original_stdout = destination
        binding.output = self.output
        binding.root = self.output / p.TRANSPORT
        binding.records = {p.receipt_name(i): (binding.root / p.receipt_name(i)).read_bytes()
                           for i in range(3)}
        return binding

    def test_regular_owned_file_has_real_fileno_and_does_not_publish(self):
        sink = io.StringIO()
        def main():
            self.assertTrue(stat.S_ISREG(os.fstat(sys.stdout.fileno()).st_mode))
            print("complete original unicode: \u03b1")
            return 0
        with contextlib.redirect_stdout(sink):
            code, target = p.capture_original_main(main, self.output)
            self.assertEqual(code, 0)
            self.assertIs(target, sink)
        self.assertEqual(sink.getvalue(), "")
        raw = (self.output / p.TRANSPORT / p.STDOUT).read_bytes()
        self.assertEqual(raw, "complete original unicode: \u03b1\n".encode())
        meta = json.loads((self.output / p.TRANSPORT / p.STDOUT_META).read_bytes())
        self.assertTrue(meta["complete_stdout"])
        self.assertFalse(meta["success_published"])

    def test_complete_admit_precedes_exact_original_success_publication(self):
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            fixture = self.receipt_fixture()
            binding = self.publication(sink)
            binding.finished = False
            with self.assertRaisesRegex(ValueError, "complete successful"):
                binding.publish_stdout()
            self.assertEqual(sink.getvalue(), "")
            self.admit(fixture)
            binding.finished = True
            binding.publish_stdout()
            self.assertEqual(sink.getvalue().encode(), p.control_stdout(fixture[0]))
            with self.assertRaisesRegex(ValueError, "complete successful"):
                binding.publish_stdout()

    def test_original_main_failure_preserves_full_stdout_and_error_object(self):
        error = RuntimeError("actual original main failed")
        sink = io.StringIO()
        def main():
            print("complete original diagnostic")
            raise error
        with contextlib.redirect_stdout(sink):
            with self.assertRaises(RuntimeError) as caught:
                p.capture_original_main(main, self.output)
            self.assertIs(caught.exception, error)
        self.assertEqual(sink.getvalue(), "")
        self.assertEqual((self.output / p.TRANSPORT / p.STDOUT).read_bytes(),
                         b"complete original diagnostic\n")
        meta = json.loads((self.output / p.TRANSPORT / p.STDOUT_META).read_bytes())
        self.assertEqual(meta["status"], "HOLD")
        self.assertTrue(meta["complete_stdout"])
        self.assertFalse(meta["success_published"])

    def test_nonzero_original_main_keeps_full_stdout_and_refuses(self):
        sink = io.StringIO()
        def main():
            print("actual main nonzero")
            return 1
        with contextlib.redirect_stdout(sink), self.assertRaisesRegex(ValueError, "did not succeed"):
            p.capture_original_main(main, self.output)
        self.assertEqual(sink.getvalue(), "")
        self.assertEqual((self.output / p.TRANSPORT / p.STDOUT).read_bytes(), b"actual main nonzero\n")

    def test_admission_failure_does_not_publish_original_success(self):
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            fixture = self.receipt_fixture()
            path = self.output / p.TRANSPORT / p.receipt_name(0)
            self.rewrite(path, lambda v: v.update(bounded_scope_elapsed_ns=123))
            with self.assertRaisesRegex(ValueError, "receipt changed"):
                self.admit(fixture)
        self.assertEqual(sink.getvalue(), "")
        self.assertEqual((self.output / p.TRANSPORT / p.STDOUT).read_bytes(),
                         p.control_stdout(fixture[0]))

    def test_actual_64_mib_boundary_refuses_incomplete_stream(self):
        sink = io.StringIO()
        def main():
            sys.stdout.write("x" * (64 << 20))
            sys.stdout.write("!")
            return 0
        with contextlib.redirect_stdout(sink), self.assertRaises(OverflowError):
            p.capture_original_main(main, self.output)
        path = self.output / p.TRANSPORT / p.STDOUT
        self.assertEqual(path.stat().st_size, 64 << 20)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                         hashlib.sha256(b"x" * (64 << 20)).hexdigest())
        meta = json.loads((self.output / p.TRANSPORT / p.STDOUT_META).read_bytes())
        self.assertEqual(meta["rejected_write_bytes"], 1)
        self.assertFalse(meta["complete_stdout"])
        self.assertEqual(meta["status"], "HOLD")
        self.assertEqual(sink.getvalue(), "")

    def test_unaccounted_fileno_write_is_rejected(self):
        sink = io.StringIO()
        def main():
            os.write(sys.stdout.fileno(), b"not written through original Python print")
            return 0
        with contextlib.redirect_stdout(sink), self.assertRaisesRegex(ValueError, "bypassed"):
            p.capture_original_main(main, self.output)
        self.assertEqual(sink.getvalue(), "")
        private = self.output.with_name(self.output.name + ".aggregate-stdout-private")
        self.assertEqual((private / p.STDOUT).read_bytes(),
                         b"not written through original Python print")

    def test_changed_stdout_after_admit_cannot_publish(self):
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            fixture = self.receipt_fixture()
            self.admit(fixture)
            binding = self.publication(sink)
            path = self.output / p.TRANSPORT / p.STDOUT
            path.chmod(0o600);path.write_bytes(path.read_bytes() + b"\n");path.chmod(0o400)
            with self.assertRaisesRegex(ValueError, "stdout differs"):
                binding.publish_stdout()
        self.assertEqual(sink.getvalue(), "")

    def test_foreign_or_short_publication_destination_refused(self):
        fixture = self.receipt_fixture()
        sink = io.StringIO()
        binding = self.publication(sink)
        with self.assertRaisesRegex(ValueError, "destination changed"):
            binding.publish_stdout()
        class Short(io.StringIO):
            def write(self, text):
                return len(text) - 1
        short = Short()
        binding.original_stdout = short
        with contextlib.redirect_stdout(short), self.assertRaisesRegex(ValueError, "truncated"):
            binding.publish_stdout()
        self.assertFalse(binding.published)

    def test_first_error_and_cause_preserved_through_outer_guard(self):
        class First(RuntimeError):
            def add_note(self, _):
                raise RuntimeError("virtual add_note")
        first = First("first original control failure")
        cause = OSError("original reason")
        first.__cause__ = cause
        current = ValueError("old profile cleanup failure")
        def final_guard():
            raise ValueError("final identity failure")
        with self.assertRaises(First) as caught:
            p.preserve_failure(first, current, final_guard)
        self.assertIs(caught.exception, first)
        self.assertIs(first.__cause__, cause)
        self.assertIn("final identity failure", first.__notes__[0])

    def test_late_source_time_change_is_still_rejected_after_context_exit(self):
        with self.modules() as (pipeline, _rust, _storage):
            binding = self.binding(pipeline)
            binding.current = self.before
            self.actual_mutator(1)
            with self.assertRaisesRegex(ValueError, "after all profile contexts"):
                binding.final_source_guard(None, lambda: None)

    def test_exact_original_main_only_prints_final_collect_summary(self):
        raw = (self.source / "scripts/hia_native_rust_pipeline.py").read_text()
        module = ast.parse(raw)
        main = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        collect = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "collect")
        prints = [n for n in ast.walk(main) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Name) and n.func.id == "print"]
        self.assertEqual(len(prints), 1)
        self.assertEqual(ast.get_source_segment(raw, prints[0]),
                         "print(json.dumps(result, sort_keys=True))")
        self.assertFalse(any(isinstance(n, ast.Attribute) and n.attr in
                            ("fileno", "buffer", "stdout") for n in ast.walk(main)))
        returns = [n for n in ast.walk(collect) if isinstance(n, ast.Return)]
        self.assertEqual(len(returns), 1)
        self.assertEqual({k.value for k in returns[0].value.keys},
                         {"status", "recipes", "checks", "whole_runtime_replaced"})

    def test_dispatcher_flag_gates_held_collect_and_capture_after_bind(self):
        raw = (Path(p.__file__).parent / "hia_native_observer_pipeline.py").read_text()
        node = next(n for n in ast.parse(raw).body
                    if isinstance(n, ast.FunctionDef) and n.name == "main")
        text = ast.get_source_segment(raw, node)
        self.assertIn('arguments[0] == "collect"', text)
        self.assertIn("args.batch_fixture_profile and args.view_public_profile", text)
        self.assertLess(text.index("real_os_binding.selection.bind_original(entry.r)"),
                        text.index("mutation_epochs.Binding("))
        self.assertLess(text.index("mutation_epochs.Binding("), text.index("aggregate_binding.capture_main()"))
        self.assertLess(text.index("chosen.require_output()"), text.index("aggregate_complete = True"))
        self.assertLess(text.index("aggregate_binding.final_source_guard("),
                        text.index("aggregate_binding.publish_stdout()"))
        self.assertIn("result = entry.main() if aggregate_binding is None", text)
'''
edit('\n\nif __name__ == "__main__":',new+'\n\nif __name__ == "__main__":')
inverse=s
for e in reversed(edits):
 assert inverse.count(e["after"])==1
 inverse=inverse.replace(e["after"],e["before"])
assert inverse==old
p.write_text(s)
(root/"tests-v2-to-v3-exact-edits.json").write_text(json.dumps(edits,indent=2)+"\n")
print(json.dumps({"bytes":len(s.encode()),"sha256":hashlib.sha256(s.encode()).hexdigest(),"edits":len(edits)}))

