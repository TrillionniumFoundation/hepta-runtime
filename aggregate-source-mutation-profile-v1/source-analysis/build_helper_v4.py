from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parent
path=root/"candidate/.github/scripts/hia_native_aggregate_mutation_profile.py"
before=path.read_text()
edits=[]
def edit(a,b):
 global before
 assert before.count(a)==1,a[:100]
 edits.append({"before":a,"after":b})
 before=before.replace(a,b)
edit("import hashlib\n","import hashlib\nimport io\n")
edit('INDEX = "index.json"\n','INDEX = "index.json"\nSTDOUT = "original-entry.stdout"\nSTDOUT_META = "original-entry.stdout.json"\n')
edit('wanted = {"PROFILE", "TRANSPORT", "INDEX", "MAX_RECEIPT_BYTES", "FIELDS",',
     'wanted = {"PROFILE", "TRANSPORT", "INDEX", "STDOUT", "STDOUT_META", "MAX_RECEIPT_BYTES", "FIELDS",')
new=r'''
def control_stdout(report):
    """The sole print at the unchanged original collect main's return."""
    value = {"status": "PASS", "recipes": len(report["original_rust_comparisons"]),
             "checks": len(report["checks"]), "whole_runtime_replaced": False}
    return (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")


def retain_capture(root, name, raw):
    require(len(raw) <= MAX_RECEIPT_BYTES, "retained original stdout exceeds its explicit bound")
    with filesystem._new_file(root, name, 0o400) as descriptor:
        filesystem._write(descriptor, raw)
    actual, mode, _ = read_file(root, name, bound=MAX_RECEIPT_BYTES)
    require(actual == raw and mode == 0o400, "complete retained original stdout differs")


def capture_original_main(main, output):
    """Retain the real Python stdout in an owned regular file before publication.

    The frozen collect main emits one final JSON line. Its three control
    subprocesses retain their separate original stdout/stderr files. The 64 MiB
    member limit is far above that fixed line; a changed writer never receives
    success for a truncated stream. The original stderr is never redirected.
    """
    output = Path(output).absolute()
    private = output.with_name(output.name + ".aggregate-stdout-private")
    filesystem._make_private(private, {})
    previous = sys.stdout
    primary, result, rejected_bytes, raw = None, None, 0, b""
    captured_count = 0
    try:
        with filesystem._new_file(private, STDOUT, 0o400) as descriptor:
            with os.fdopen(os.dup(descriptor), "w", encoding="utf-8",
                           errors="strict", newline="") as stream:
                class Output:
                    encoding, errors = "utf-8", "strict"
                    def write(self, text):
                        nonlocal captured_count, rejected_bytes
                        require(type(text) is str, "original Python stdout wrote non-text")
                        size = len(text.encode("utf-8"))
                        if captured_count + size > MAX_RECEIPT_BYTES:
                            rejected_bytes += size
                            raise OverflowError("original stdout exceeds 64 MiB; retained prefix is not complete")
                        count = stream.write(text)
                        require(count == len(text), "original stdout write was truncated")
                        captured_count += size
                        return count
                    def flush(self):
                        return stream.flush()
                    def fileno(self):
                        return stream.fileno()
                    def isatty(self):
                        return False
                    def writable(self):
                        return True
                selected = Output()
                sys.stdout = selected
                try:
                    result = main()
                except BaseException as error:
                    primary = error
                finally:
                    if sys.stdout is selected:
                        sys.stdout = previous
                    else:
                        error = ValueError("aggregate stdout ownership changed")
                        if primary is None:
                            primary = error
                        else:
                            BaseException.add_note(primary, "Original stdout restoration: " + repr(error))
                    stream.flush()
                    os.fsync(stream.fileno())
    except BaseException as secondary:
        if primary is None:
            primary = secondary
        elif secondary is not primary:
            BaseException.add_note(primary, "Original stdout retention: " + repr(secondary))
    # This exact private file is preserved even when a callback or admission
    # failed. Never call a prefix a complete original stream.
    try:
        raw, _, _ = read_file(private, STDOUT, bound=MAX_RECEIPT_BYTES)
        require(len(raw) == captured_count, "original stdout bypassed the bound or was truncated")
        root = output / TRANSPORT
        if not root.exists():
            filesystem._make_private(root, {})
        retain_capture(root, STDOUT, raw)
        meta = {"schema": PROFILE + ".stdout-capture",
            "status": "CAPTURED" if primary is None else "HOLD",
            "original_python_stdout": pin(raw), "rejected_write_bytes": rejected_bytes,
            "complete_stdout": rejected_bytes == 0 and len(raw) == captured_count,
            "original_returncode": result if type(result) is int else None,
            "original_stderr_redirected": False, "success_published": False,
            "capture_private_root": str(private),
            "error": None if primary is None else {"type": type(primary).__name__, "message": str(primary)}}
        write_new(root, STDOUT_META, meta)
        if primary is None:
            require(type(result) is int and result == 0, "original aggregate main did not succeed")
    except BaseException as secondary:
        if primary is None:
            primary = secondary
        elif secondary is not primary:
            BaseException.add_note(primary, "Complete original stdout custody: " + repr(secondary))
    if primary is not None:
        raise BaseException.with_traceback(primary, primary.__traceback__)
    return result, previous


def read_captured(output, report):
    root = Path(output) / TRANSPORT
    raw, mode, _ = read_file(root, STDOUT, bound=MAX_RECEIPT_BYTES)
    meta_raw, meta = read_receipt(root, STDOUT_META)
    require(mode == 0o400 and raw == control_stdout(report),
            "complete unchanged original collect stdout differs")
    require(set(meta) == {"schema", "status", "original_python_stdout", "rejected_write_bytes",
            "complete_stdout", "original_returncode", "original_stderr_redirected",
            "success_published", "capture_private_root", "error"}
            and meta.get("schema") == PROFILE + ".stdout-capture"
            and meta.get("status") == "CAPTURED" and meta.get("complete_stdout") is True
            and type(meta.get("original_returncode")) is int and meta["original_returncode"] == 0
            and type(meta.get("rejected_write_bytes")) is int and meta["rejected_write_bytes"] == 0
            and meta.get("error") is None and meta.get("original_stderr_redirected") is False
            and meta.get("success_published") is False
            and meta.get("capture_private_root") == str(Path(output).with_name(
                Path(output).name + ".aggregate-stdout-private")),
            "complete original stdout capture did not succeed")
    same(meta["original_python_stdout"], pin(raw), "original captured stdout pin differs")
    return raw, meta_raw


def preserve_failure(primary, current, verify):
    """Preserve the first business error through every outer strict finalizer."""
    secondary = None
    try:
        verify()
    except BaseException as error:
        secondary = error
    first = primary if primary is not None else current
    if first is not None:
        if secondary is not None and secondary is not first:
            BaseException.add_note(first, "Aggregate final source custody: " + repr(secondary))
        if first is not current:
            raise BaseException.with_traceback(first, first.__traceback__)
        return
    if secondary is not None:
        raise secondary

'''
edit('\ndef admit(output, source, inventory, rust, implementations, arguments, report):',new+'\ndef admit(output, source, inventory, rust, implementations, arguments, report):')
edit('namespace(root, [INDEX, *names])\n    index_raw, index = read_receipt(root, INDEX)',
     'namespace(root, [INDEX, STDOUT, STDOUT_META, *names])\n    captured_raw, captured_meta = read_captured(output, report)\n    index_raw, index = read_receipt(root, INDEX)')
edit('same(index.get("original_result"), pin(result_raw), "original complete aggregate report changed")',
     'same(index.get("original_result"), pin(result_raw), "original complete aggregate report changed")\n    same(index.get("original_stdout"), pin(captured_raw), "original stdout index binding differs")\n    same(index.get("original_stdout_capture"), pin(captured_meta), "original capture index binding differs")')
edit('"implementations", "arguments", "original_result", "stages", "stage_files",',
     '"implementations", "arguments", "original_result", "original_stdout", "original_stdout_capture", "stages", "stage_files",')
edit('    namespace(root, [INDEX, *names])\n    return copy.deepcopy(index)',
     '    require(read_captured(output, report) == (captured_raw, captured_meta),\n            "original captured stdout changed during full admission")\n    namespace(root, [INDEX, STDOUT, STDOUT_META, *names])\n    return copy.deepcopy(index)')
edit('        self.current = None\n        self.lock = threading.RLock()',
     '        self.current = None\n        self.original_stdout = None\n        self.published = False\n        self.entry_called = False\n        self.lock = threading.RLock()')
edit('        self.collect_code = self.pipeline.collect.__code__',
     '        self.collect_code = self.pipeline.collect.__code__\n        exact_function(self.pipeline.main, self.codes["scripts/hia_native_rust_pipeline.py"]["main"],\n                       self.pipeline, "main")\n        self.original_main = self.pipeline.main')
edit('                and self.pipeline.collect.__code__ is self.collect_code,',
     '                and self.pipeline.collect.__code__ is self.collect_code\n                and self.pipeline.main is self.original_main\n                and public.same_code(self.original_main.__code__,\n                    self.codes["scripts/hia_native_rust_pipeline.py"]["main"]),')
edit('            namespace(self.root, self.records)\n            result_raw, _, _ = read_file(self.output, "result.json")',
     '            namespace(self.root, [STDOUT, STDOUT_META, *self.records])\n            result_raw, _, _ = read_file(self.output, "result.json")')
edit('            index = {\n                "schema": PROFILE,',
     '            captured_raw, captured_meta = read_captured(self.output, report)\n            index = {\n                "schema": PROFILE,')
edit('"arguments": self.arguments, "original_result": pin(result_raw),',
     '"arguments": self.arguments, "original_result": pin(result_raw),\n                "original_stdout": pin(captured_raw), "original_stdout_capture": pin(captured_meta),')
insert=r'''
    def capture_main(self):
        require(self.active and not self.entry_called and not self.finished,
                "one held original main call is required")
        self.entry_called = True
        self._owner()
        try:
            result, destination = capture_original_main(self.original_main, self.output)
            self.original_stdout = destination
            return result
        except BaseException as primary:
            if self.first_error is None:
                self.first_error = primary
            raise

    def final_source_guard(self, current_error, original_guard):
        def verify():
            original_guard()
            same(capture_source(self.source, self.inventory), self.current,
                 "complete source identity changed after all profile contexts closed")
            require(implementation_identity(self.implementation_root) == self.implementations,
                    "aggregate implementation changed after all profile contexts closed")
        preserve_failure(self.first_error, current_error, verify)

    def publish_stdout(self):
        require(not self.active and self.finished and not self.published
                and self.first_error is None and self.original_stdout is not None,
                "complete successful closed aggregate required before stdout publication")
        root = self.root
        names = [receipt_name(i) for i in range(len(STAGES))]
        namespace(root, [INDEX, STDOUT, STDOUT_META, *names])
        index_raw, index = read_receipt(root, INDEX)
        result_raw, _, _ = read_file(self.output, "result.json")
        report = filesystem.unique_json(result_raw)
        same(index["original_result"], pin(result_raw), "aggregate result changed before publication")
        raw, meta = read_captured(self.output, report)
        same(index["original_stdout"], pin(raw), "original stdout changed before publication")
        same(index["original_stdout_capture"], pin(meta), "capture changed before publication")
        for name in names:
            actual = read_receipt(root, name)[0]
            require(actual == self.records[name], "stage receipt changed before stdout publication")
        require(read_receipt(root, INDEX)[0] == index_raw, "index changed before stdout publication")
        require(sys.stdout is self.original_stdout, "original stdout destination changed")
        text = raw.decode("utf-8", "strict")
        written = self.original_stdout.write(text)
        require(written is None or written == len(text), "original stdout publication was truncated")
        self.original_stdout.flush()
        self.published = True

'''
edit('    def __exit__(self, kind, error, trace):',insert+'    def __exit__(self, kind, error, trace):')
original=path.read_text()
inverse=before
for e in reversed(edits):
 assert inverse.count(e["after"])==1
 inverse=inverse.replace(e["after"],e["before"])
assert inverse==original
path.write_text(before)
(root/"helper-v3-to-v4-exact-edits.json").write_text(json.dumps(edits,indent=2)+"\n")
print(json.dumps({"edits":len(edits),"bytes":len(before.encode()),"sha256":hashlib.sha256(before.encode()).hexdigest()}))

