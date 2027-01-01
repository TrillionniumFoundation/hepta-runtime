"""Read-only current-G3 consumer and source-packer admission.

The compiler repository is an explicit, unchanged input. These four driver
files are captured separately; they never alter its compiler source inventory.
A CurrentG3 context independently admits all G0/G1/G2/G3 stages once, retains
their actual bytes/custody, and rechecks that custody at each consumer boundary.
It is not a cold/default/whole-product qualification or a target execution.
"""
from __future__ import annotations
import base64
from contextlib import contextmanager
from hashlib import sha256
import importlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
import zlib

HERE = Path(__file__).resolve().parent
DRIVER_FILES = (
    "current_consumer_admission.py", "run_current_consumer.py",
    "run_current_source_slot_bridge.py", "test_current_consumer_bindings.py",
)
REQUEST_SCHEMA = "hepta.audit.current-G3-consumer-request.v2"
CHILD_SCHEMA = "hepta.audit.current-G3-consumer-child.v2"
REPORT_SCHEMA = "hepta.audit.current-G3-consumer.v2"
STATUS = "CURRENT_G3_COMPLETE_CONSUMER_COMPILED_UNEXECUTED"
BRIDGE_REQUEST_SCHEMA = "hepta.audit.current-G3-source-bridge-request.v2"
BRIDGE_CHILD_SCHEMA = "hepta.audit.current-G3-source-bridge-child.v2"
BRIDGE_REPORT_SCHEMA = "hepta.audit.current-G3-source-bridge.v2"
BRIDGE_STATUS = "CURRENT_G3_HIA_BRIDGED_CONSUMER_UNEXECUTED"
BUDGETS = {"wall_seconds": 20, "CPU_seconds": 10, "cleanup_seconds": 3}
LIMIT = 1 << 20
BINDING_FIELDS = (
    "source_map_sha256", "driver_source_map_sha256", "corpus_sha256",
    "selection_sha256", "baseline_selection_sha256",
    "baseline_chain_report_sha256", "generations_report_sha256",
    "source_sha256", "workspace_sha256", "partition_sha256",
)
BRIDGE_BINDING_FIELDS = (
    "source_map_sha256", "driver_source_map_sha256", "baseline_chain_report_sha256",
    "generations_report_sha256", "consumer_report_sha256", "packer_report_sha256",
    "packer_selection_sha256", "packer_image_sha256", "bridge_source_sha256",
    "bridge_metadata_sha256", "target_image_sha256", "packet_sha256",
)
BRIDGE_REQUEST_KEYS = frozenset(("schema", "source_root", "driver_root", "budgets",
    "target_image_bytes", "target_entry_offset", *BRIDGE_BINDING_FIELDS))
REQUEST_KEYS = frozenset((
    "schema", "source_root", "driver_root", "namespace", "parts", "entry", "budgets",
    *BINDING_FIELDS,
))

def require(value, message):
    if not value:
        raise ValueError(message)

def digest(raw):
    return sha256(raw).hexdigest()

def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate retained JSON member")
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite retained JSON number: " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)

def check_digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None

def driver_snapshot(selection, observer):
    names = tuple(sorted(path.name for path in HERE.iterdir() if path.suffix == ".py"))
    require(names == tuple(sorted(DRIVER_FILES)), "closed current consumer driver inventory required")
    require(not any(path.suffix in (".pyc", ".pyo", ".so", ".pyd")
                    or path.name == "__pycache__" for path in HERE.rglob("*")),
            "driver cache or import shadow is not a source identity")
    captures = tuple(selection.capture_file(HERE / name, LIMIT) for name in DRIVER_FILES)
    raw = observer.canonical({"schema": "hepta.audit.current-G3-driver-source-map.v1",
        "root": str(HERE), "files": {item.path.name: {
            "bytes": len(item.raw), "sha256": digest(item.raw)} for item in captures}})
    return raw, captures

def capture_driver_files(expected, observer, selection):
    pins, captures = driver_snapshot(selection, observer)
    require(pins == expected, "captured driver bytes differ from admitted source map")
    result = {item.path.name: item.raw for item in captures}
    for item in captures:
        item.recheck()
    return result

def captured_driver_command(driver, arguments, files):
    """Transport admitted Python bytes in argv; never execute a pathname again.

    Compression only transports complete source. The owner command embeds every
    byte and is reproduced exactly when its original receipt is admitted.
    """
    require(driver in ("run_current_consumer.py", "run_current_source_slot_bridge.py")
            and type(arguments) is list and all(type(item) is str for item in arguments)
            and type(files) is dict and set(files) == set(DRIVER_FILES)
            and all(type(raw) is bytes and 0 < len(raw) <= LIMIT for raw in files.values()),
            "closed captured driver command required")
    payload = json.dumps({name: raw.decode("utf-8") for name, raw in sorted(files.items())},
                         sort_keys=True, separators=(",", ":")).encode()
    encoded = base64.b64encode(zlib.compress(payload, 9)).decode("ascii")
    admission_path, driver_path = str(HERE / "current_consumer_admission.py"), str(HERE / driver)
    program = ("import base64,json,sys,types,zlib\n"
        "_sources=json.loads(zlib.decompress(base64.b64decode(" + repr(encoded) + ")))\n"
        "_name='_hia_current_g3_consumer_admission'\n"
        "if _name in sys.modules: raise ValueError('duplicate captured admission module')\n"
        "_admission=types.ModuleType(_name)\n"
        "_admission.__file__=" + repr(admission_path) + "\n"
        "sys.modules[_name]=_admission\n"
        "exec(compile(_sources['current_consumer_admission.py'].encode('utf-8'),"
        "_admission.__file__,'exec',dont_inherit=True),_admission.__dict__)\n"
        "__file__=" + repr(driver_path) + "\n"
        "__package__=None\n"
        "sys.argv[0]=__file__\n"
        "exec(compile(_sources[" + repr(driver) + "].encode('utf-8'),__file__,"
        "'exec',dont_inherit=True),globals())\n")
    command = [sys.executable, "-I", "-B", "-c", program, *arguments]
    require(len(json.dumps(command).encode()) <= 55000,
            "captured command exceeds unchanged original owner request bound")
    return command

def bootstrap(compiler_root, output):
    compiler_root = Path(compiler_root).resolve(strict=True)
    require(compiler_root.is_dir() and not (compiler_root / "experiments/hia_compiler_owners_modular").samefile(HERE),
            "separate immutable compiler repository required")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
            "isolated Python without bytecode writes required")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ),
            "current consumer refuses ambient native selectors")
    sys.path.insert(0, str(compiler_root))
    chain = importlib.import_module("experiments.hia_compiler_owners_modular.run_recursive_bool_chain")
    require(Path(chain.__file__).resolve() == compiler_root /
            "experiments/hia_compiler_owners_modular/run_recursive_bool_chain.py",
            "compiler import did not originate in the explicit compiler repository")
    observer, transport, selection, _old = chain.bootstrap(Path(output))
    pipeline = importlib.import_module("experiments.hia_compiler_owners_modular.bool_pipeline")
    behavior = importlib.import_module("experiments.hia_compiler_owners_modular.run_behavior")
    require(chain.BUDGETS == BUDGETS and chain.TOTAL_NATIVE_CALLS == 160
            and chain.GENERATIONS == (0, 1, 2, 3)
            and chain.FIXED_POINT_GENERATIONS == (1, 2, 3),
            "original current-G3 lineage and owner budgets required")
    return compiler_root, observer, transport, selection, pipeline, chain, behavior

def validate_request(value, compiler_root):
    require(type(value) is dict and set(value) == REQUEST_KEYS
            and value["schema"] == REQUEST_SCHEMA
            and value["source_root"] == str(compiler_root) and value["driver_root"] == str(HERE)
            and value["entry"] == "f0" and value["budgets"] == BUDGETS
            and type(value["parts"]) is int and 1 <= value["parts"] <= 64
            and type(value["namespace"]) is str and 0 < len(value["namespace"]) <= 80
            and re.fullmatch("[A-Za-z_][A-Za-z_0-9]*", value["namespace"]) is not None
            and all(check_digest(value[key]) for key in BINDING_FIELDS),
            "closed current-G3 consumer source/request/lineage required")

def validate_bridge_request(value, compiler_root):
    require(type(value) is dict and set(value) == BRIDGE_REQUEST_KEYS
            and value["schema"] == BRIDGE_REQUEST_SCHEMA
            and value["source_root"] == str(compiler_root) and value["driver_root"] == str(HERE)
            and value["budgets"] == BUDGETS
            and all(check_digest(value[key]) for key in BRIDGE_BINDING_FIELDS)
            and type(value["target_image_bytes"]) is int
            and 256 <= value["target_image_bytes"] < LIMIT
            and type(value["target_entry_offset"]) is int
            and 256 <= value["target_entry_offset"] <= value["target_image_bytes"] - 13,
            "closed current-G3 source-packer request and slot extent required")

def bind_owner(folder, declared, observer, selection, *, command_tail=None):
    """A successful summary cannot override the original supervisor receipt."""
    receipt = selection.capture_file(folder / "owner.json", 1 << 20)
    request = selection.capture_file(folder / "owner.json.request.json", 65536)
    implementation = selection.capture_file(observer.ROOT / "tools/hia_selfhost_process_owner.py", LIMIT)
    raw, wanted = document(receipt.raw), document(request.raw)
    require(type(raw) is dict and type(wanted) is dict
            and declared == {**raw, "receipt_sha256": digest(receipt.raw), "supervisor_returncode": 0}
            and observer.owner_completed(declared)
            and raw["request_sha256"] == digest(request.raw)
            and raw["implementation_sha256"] == wanted["implementation_sha256"] == digest(implementation.raw)
            and raw["schema"] == wanted["schema"]
            and wanted["cwd"] == str(folder)
            and wanted["qualification_seconds"] == 20 and wanted["cleanup_seconds"] == 3
            and wanted["receipt_path"] == str(folder / "owner.json")
            and wanted["stdout_path"] == str(folder / "child.stdout.raw")
            and wanted["stderr_path"] == str(folder / "child.stderr.raw")
            and type(wanted["started_ns"]) is int and type(wanted["deadline_ns"]) is int
            and wanted["deadline_ns"] - wanted["started_ns"] == 20_000_000_000,
            "actual original owner receipt/request differs from its successful summary")
    if command_tail is not None:
        require(type(wanted["command"]) is list and len(wanted["command"]) == 3 + len(command_tail)
                and wanted["command"][1:3] == ["-I", "-B"]
                and wanted["command"][3:] == list(command_tail),
                "owner command does not select the pinned current driver and request")
    for item in (receipt, request, implementation):
        item.recheck()
    return (receipt, request, implementation)

class EvidenceTree:
    """Digest-only physical custody for all original files, including mutable backings."""
    def __init__(self, root, selection):
        self.root, self.selection = Path(root).resolve(strict=True), selection
        self.files = {}
        for path in self._paths():
            item = selection.capture_file(path, (64 << 20) + 96)
            self.files[path.relative_to(self.root).as_posix()] = (
                item.identity, len(item.raw), digest(item.raw))
        self.recheck()

    def _paths(self):
        import stat
        paths = []
        for path in self.root.rglob("*"):
            mode = path.lstat().st_mode
            require(stat.S_ISDIR(mode) or stat.S_ISREG(mode),
                    "nonordinary member in admitted generation evidence")
            if stat.S_ISREG(mode):
                paths.append(path)
        require(0 < len(paths) <= 8192, "bounded complete generation evidence inventory required")
        return tuple(sorted(paths))

    def recheck(self):
        paths = self._paths()
        require({path.relative_to(self.root).as_posix() for path in paths} == set(self.files),
                "admitted generation evidence file inventory changed")
        for path in paths:
            identity, size, expected = self.files[path.relative_to(self.root).as_posix()]
            item = self.selection.capture_file(path, size)
            require(item.identity == identity and len(item.raw) == size and digest(item.raw) == expected,
                    "original generation file bytes or custody changed: " + str(path))

class CurrentG3:
    """One strict 160-stage admission, reusable only while every capture is stable."""
    def __init__(self, compiler_root, baseline, baseline_sha, generations, generations_sha, scratch):
        self.root, self.observer, self.transport, self.selection, self.pipeline, self.chain, self.behavior = \
            bootstrap(compiler_root, scratch)
        require(check_digest(baseline_sha) and check_digest(generations_sha),
                "explicit complete baseline and generation report digests required")
        self.baseline = Path(baseline).resolve(strict=True)
        self.generations = Path(generations).resolve(strict=True)
        self.baseline_sha, self.generations_sha = baseline_sha, generations_sha
        trees = (EvidenceTree(self.baseline, self.selection), EvidenceTree(self.generations, self.selection))
        self.pins, source_captures = self.chain.snapshot(self.observer, self.selection)
        self.driver_pins, driver_captures = driver_snapshot(self.selection, self.observer)
        from experiments.hia_compiler_owners_modular.recursive_bool_generations import admit
        self.corpus, self.selected, images, captures = admit(self.generations, generations_sha,
            self.baseline, baseline_sha, self.pins, self.observer, self.transport, self.selection, self.chain)
        self.images = dict(images)
        self._bound_state = (self.root, self.baseline, self.generations, baseline_sha, generations_sha,
            self.pins, self.driver_pins, self.corpus, self.selected, tuple(sorted(self.images.items())))
        extra = []
        for generation in self.chain.GENERATIONS:
            for role in self.selection.ROLES:
                folder = self.generations / ("G" + str(generation) + "-" + role)
                stage = self.selection.capture_file(folder / "report.json", 2 << 20)
                extra.extend(bind_owner(folder, document(stage.raw)["owner"],
                    self.observer, self.selection))
                extra.append(stage)
        self.captures = (*source_captures, *driver_captures, *captures, *extra, *trees)
        self.recheck()

    def recheck(self):
        require((self.root, self.baseline, self.generations, self.baseline_sha, self.generations_sha,
            self.pins, self.driver_pins, self.corpus, self.selected, tuple(sorted(self.images.items()))) == self._bound_state,
            "shared current-G3 context lineage or image bytes changed")
        # No successful context leaves this boundary until every original read
        # and both fresh source snapshots have completed in their original order.
        with context_read_boundary(self.captures):
            for capture in self.captures:
                capture.recheck()
            require(self.chain.snapshot(self.observer, self.selection)[0] == self.pins,
                    "admitted compiler inventory changed")
            require(driver_snapshot(self.selection, self.observer)[0] == self.driver_pins,
                    "current consumer driver inventory changed")

    def handoff(self):
        self.recheck()
        return {"source-map.json": self.pins, "driver-source-map.json": self.driver_pins,
            "corpus.json": self.corpus, "selected-owners.json": self.selected, **self.images}

def check_context(context):
    require(type(context) is CurrentG3, "actual independently admitted current-G3 context required")
    context.recheck()


# Larger complete domains keep the original digest reader. No failed read or
# native producer is retried with a different validation path.
MAX_RETAINED_EVIDENCE_BYTES = 2 << 30


class RetainedEvidenceBytes:
    """Full rereads compared with bytes admitted during this construction."""

    def __init__(self, original):
        require(type(original) is EvidenceTree, "original complete evidence tree required")
        original.recheck()
        metadata = tuple(sorted(original.files.items()))
        rows = []
        for name, (identity, size, expected) in metadata:
            item = original.selection.capture_file(original.root / name, size)
            require(item.identity == identity and len(item.raw) == size and digest(item.raw) == expected,
                    "original generation file bytes or custody changed: " + str(original.root / name))
            require(type(item.identity) is tuple and len(item.identity) == 9
                    and all(type(value) is int for value in item.identity),
                    "immutable original physical identity required")
            require(type(item.raw) is bytes, "immutable complete evidence bytes required")
            rows.append((name, identity, size, expected, item.raw))
        original.recheck()
        self.original = original
        self.source = (original.root, original.selection, metadata)
        self.rows = tuple(rows)
        self.paths = tuple(str(original.root / row[0]) for row in self.rows)
        self._bound = (self.original, self.source, self.rows, self.paths)
        self.parallel = self._parallel_bound = None
        self.recheck()

    def recheck(self):
        require(self.original is self._bound[0] and self.source is self._bound[1]
                and self.rows is self._bound[2] and self.paths is self._bound[3]
                and all(type(row) is tuple and len(row) == 5 and type(row[4]) is bytes
                        for row in self.rows),
                "retained evidence byte binding changed")
        original = self.original
        require((original.root, original.selection, tuple(sorted(original.files.items()))) == self.source,
                "retained original evidence tree binding changed")
        paths = original._paths()
        require({str(path) for path in paths} == set(self.paths),
                "admitted generation evidence file inventory changed")
        require(self.parallel is self._parallel_bound,
                "retained evidence read owner changed")
        if self.parallel is not None:
            require(type(self.parallel) is CompleteEvidenceReadPool,
                    "actual complete evidence read owner required")
            self.parallel.recheck(self, paths)
            return
        retained = {path: (identity, size, expected, raw)
                    for path, (_name, identity, size, expected, raw) in zip(self.paths, self.rows)}
        # Preserve sorted failure order and the same complete capture_file read.
        for path in paths:
            identity, size, _expected, raw = retained[str(path)]
            item = original.selection.capture_file(path, size)
            require(item.identity == identity and len(item.raw) == size and item.raw == raw,
                    "original generation file bytes or custody changed: " + str(path))



class FrozenFileReadBatch:
    """Keep every original frozen-file call, in its original sequence."""

    def __init__(self, selection, captures):
        require(type(captures) is tuple and captures,
                "nonempty complete frozen-file sequence required")
        kind = selection.FrozenFile
        require(type(kind) is type and kind.__dataclass_params__.frozen is True,
                "original immutable FrozenFile reader required")
        rows = []
        for item in captures:
            require(type(item) is kind and type(item.raw) is bytes
                    and type(item.identity) is tuple and len(item.identity) == 9
                    and all(type(value) is int for value in item.identity),
                    "complete immutable original frozen-file witness required")
            rows.append((item, item.path, item.raw, item.identity))
        self.selection, self.kind, self.rows = selection, kind, tuple(rows)
        self.reader, self.capture_reader = kind.recheck, selection.capture_file
        self.equality = kind.__eq__
        require(all(type(function) is type(_read_complete_slice)
                    for function in (self.reader, self.capture_reader, self.equality)),
                "original complete frozen-file functions required")
        self._bound = (self.selection, self.kind, self.rows, self.reader,
                       self.reader.__code__, self.capture_reader, self.capture_reader.__code__,
                       self.equality, self.equality.__code__)
        self.parallel = self._parallel_bound = None
        self.check_binding()

    def check_binding(self, *, defer_witnesses=False):
        require(type(defer_witnesses) is bool,
                "explicit frozen-file binding refusal policy required")
        require(self.selection is self._bound[0] and self.kind is self._bound[1]
                and self.rows is self._bound[2] and self.reader is self._bound[3]
                and self.reader.__code__ is self._bound[4]
                and self.capture_reader is self._bound[5]
                and self.capture_reader.__code__ is self._bound[6]
                and self.equality is self._bound[7] and self.equality.__code__ is self._bound[8]
                and self.selection.FrozenFile is self.kind
                and self.kind.recheck is self.reader and self.kind.__eq__ is self.equality
                and self.selection.capture_file is self.capture_reader
                and self.reader.__globals__.get("capture_file") is self.capture_reader
                and self.capture_reader.__globals__.get("FrozenFile") is self.kind,
                "original frozen-file reader binding changed")
        for position, (item, path, raw, identity) in enumerate(self.rows):
            matches = (type(item) is self.kind and item.path is path and item.raw is raw
                       and type(raw) is bytes and item.identity is identity
                       and type(identity) is tuple and len(identity) == 9
                       and all(type(value) is int for value in identity))
            if not matches:
                require(defer_witnesses, "original frozen-file witness binding changed")
                # The parent keeps the first invalid witness's original position.
                # Earlier complete reads retain their original refusal priority.
                return position
        return len(self.rows)

    def recheck(self):
        valid_prefix = self.check_binding(defer_witnesses=True)
        require(valid_prefix > 0, "original frozen-file witness binding changed")
        require(self.parallel is self._parallel_bound,
                "original frozen-file read owner changed")
        if self.parallel is None:
            for position, (item, _path, _raw, _identity) in enumerate(self.rows):
                require(position < valid_prefix, "original frozen-file witness binding changed")
                self.reader(item)
            return
        require(type(self.parallel) is CompleteEvidenceReadPool,
                "actual complete frozen-file read owner required")
        self.parallel.recheck_frozen(self)


def frozen_file_batches(captures, selection):
    """Group only adjacent original files; never deduplicate or move a check."""
    require(type(captures) is tuple, "complete ordered construction captures required")
    result, batches, pending = [], [], []
    def flush():
        if pending:
            batch = FrozenFileReadBatch(selection, tuple(pending))
            batches.append(batch)
            result.append(batch)
            pending.clear()
    for item in captures:
        if type(item) is selection.FrozenFile:
            pending.append(item)
        else:
            flush()
            result.append(item)
    flush()
    return tuple(result), tuple(batches)


class CompleteSourceByteWitnesses:
    """One reader process retains bounded, actually hashed immutable raw bytes.

    This is never a file-read or admission cache. A caller obtains a witness
    only for the original reader's current row; the reader still freshly opens
    and reads that file and checks the full byte value before using a digest.
    Exhausting the retention allowance keeps the original hashing path.
    """
    def __init__(self):
        self.owner = os.getpid()
        self.items = {}
        self.used = 0
        self._bound = self.owner, self.items
        self._used_bound = self.used

    def check_scope(self):
        require(type(self.owner) is int and self.owner == self._bound[0] == os.getpid()
                and type(self.items) is dict and self.items is self._bound[1]
                and type(self.used) is int and self.used is self._used_bound
                and 0 <= self.used <= (256 << 20) and len(self.items) <= 32768,
                "source byte witnesses left their original bounded reader process")

    def get(self, key):
        self.check_scope()
        return self.items.get(key)

    def retain(self, key, raw, factory):
        self.check_scope()
        require(type(raw) is bytes, "immutable complete source bytes required")
        if key not in self.items and len(self.items) < 32768 and len(raw) <= (256 << 20) - self.used:
            self.items[key] = factory(raw)
            self.used += len(raw)
            self._used_bound = self.used


class ProductEvidenceTree(EvidenceTree):
    """Keep original product inventory/reads; reuse only issued full-byte digests."""

    def __init__(self, root, selection, witnesses, factory, matcher):
        require(type(witnesses) is CompleteSourceByteWitnesses
                and type(factory) is type(digest) and type(matcher) is type(digest),
                "actual bounded product byte witnesses required")
        self._product_witnesses, self._product_factory, self._product_matcher = witnesses, factory, matcher
        self._product_bound = (witnesses, factory, factory.__code__, matcher, matcher.__code__)
        super().__init__(root, selection)

    def recheck(self):
        paths = self._paths()
        require({path.relative_to(self.root).as_posix() for path in paths} == set(self.files),
                "admitted generation evidence file inventory changed")
        pending, pending_bytes = [], 0
        for path in paths:
            name = path.relative_to(self.root).as_posix()
            identity, size, expected = self.files[name]
            item = self.selection.capture_file(path, size)
            reason = "original generation file bytes or custody changed: " + str(path)
            # Preserve the original row order: capture and physical refusal
            # happen before inspecting that row's optional issued byte witness.
            require(item.identity == identity and len(item.raw) == size, reason)
            cache, factory, factory_code, matcher, matcher_code = self._product_bound
            require(self._product_witnesses is cache and self._product_factory is factory
                    and self._product_matcher is matcher and factory.__code__ is factory_code
                    and matcher.__code__ is matcher_code
                    and factory.__globals__.get("source_byte_witness") is factory
                    and matcher.__globals__.get("source_byte_match") is matcher,
                    "product byte witness reader binding changed")
            key = (str(self.root), name, identity, size, expected)
            witness = cache.get(key)
            digests = matcher(witness, item.raw) if witness is not None else None
            require((digests[1] if digests is not None else digest(item.raw)) == expected, reason)
            # Stage at most the remaining shared allowance. No failed read,
            # physical check, or digest comparison publishes a partial snapshot.
            if (witness is None and len(cache.items) + len(pending) < 32768
                    and len(item.raw) <= (256 << 20) - cache.used - pending_bytes):
                pending.append((key, item.raw))
                pending_bytes += len(item.raw)
        for key, raw in pending:
            cache.retain(key, raw, factory)


_READ_SOURCE_WITNESSES = None
_READ_RUNTIME_WITNESSES = None
_READ_WITNESS_OWNER = None

_READ_WORKER_INPUTS = None
_READ_SOURCE_INPUTS = None
_READ_FROZEN_INPUTS = None
_READ_RUNTIME_INPUTS = None


def _initialize_complete_reads(inputs, source_inputs, parent, frozen_inputs=(), runtime_box=None):
    global _READ_WORKER_INPUTS, _READ_SOURCE_INPUTS, _READ_FROZEN_INPUTS, _READ_RUNTIME_INPUTS
    global _READ_SOURCE_WITNESSES, _READ_RUNTIME_WITNESSES, _READ_WITNESS_OWNER
    require(os.getppid() == parent, "evidence reader has a different process owner")
    _READ_WORKER_INPUTS = inputs
    _READ_SOURCE_INPUTS = source_inputs
    _READ_FROZEN_INPUTS = frozen_inputs
    _READ_RUNTIME_INPUTS = runtime_box[0] if runtime_box is not None else None
    _READ_SOURCE_WITNESSES = CompleteSourceByteWitnesses()
    _READ_RUNTIME_WITNESSES = CompleteSourceByteWitnesses()
    _READ_WITNESS_OWNER = (os.getpid(), _READ_SOURCE_WITNESSES, _READ_RUNTIME_WITNESSES)


def _read_complete_slice(index, indices):
    root, selection, rows = _READ_WORKER_INPUTS[index]
    count, size = 0, 0
    for position in indices:
        name, identity, expected_size, _expected_digest, raw = rows[position]
        path = root / name
        item = selection.capture_file(path, expected_size)
        require(item.identity == identity and len(item.raw) == expected_size and item.raw == raw,
                "original generation file bytes or custody changed: " + str(path))
        count += 1
        size += len(item.raw)
    return index, indices, count, size


def _read_complete_frozen_slice(index, indices):
    reader, rows = _READ_FROZEN_INPUTS[index]
    count, size = 0, 0
    for position in indices:
        item, _path, raw, _identity = rows[position]
        # This is the original FrozenFile.recheck, including its complete
        # capture_file read, nine physical fields, and exact original error.
        reader(item)
        count += 1
        size += len(raw)
    return index, indices, count, size


def _read_complete_sources(rows, kind_reason, source_reason):
    root, reader, bindings = _READ_SOURCE_INPUTS
    if len(bindings) == 4:
        return tuple(reader(root, row, kind_reason, source_reason) for row in rows)
    require(_READ_WITNESS_OWNER[0] == os.getpid()
            and _READ_SOURCE_WITNESSES is _READ_WITNESS_OWNER[1],
            "complete compiler source byte witness owner changed")
    result = []
    for row in rows:
        name, member, raw = reader(root, row, kind_reason, source_reason,
            _byte_witness=_READ_SOURCE_WITNESSES.get(row), _retain_raw=True)
        _READ_SOURCE_WITNESSES.retain(row, raw, bindings[-2][1])
        result.append((name, member))
    return tuple(result)


def _read_complete_runtime_sources(index, rows, source_bindings, binding_name):
    root, reader, bindings, _binding_name, _binding_bytes = _READ_RUNTIME_INPUTS
    for name, function, code in bindings:
        require(reader.__globals__.get(name) is function and function.__code__ is code,
                "complete Runtime source reader execution changed")
    count, size = 0, 0
    if len(bindings) != 4:
        require(_READ_WITNESS_OWNER[0] == os.getpid()
                and _READ_RUNTIME_WITNESSES is _READ_WITNESS_OWNER[2],
                "complete Runtime source byte witness owner changed")
    for name, mode, blob in rows:
        if len(bindings) == 4:
            size += reader(root, name, mode, blob, source_bindings, binding_name)
        else:
            key = name, mode, blob, binding_name
            length, raw = reader(root, name, mode, blob, source_bindings, binding_name,
                _byte_witness=_READ_RUNTIME_WITNESSES.get(key), _retain_raw=True)
            _READ_RUNTIME_WITNESSES.retain(key, raw, bindings[-2][1])
            size += length
        count += 1
    return index, count, size


@contextmanager
def context_read_boundary(captures):
    """Queue one boundary only when every capture is a known pure reader.

    Arbitrary capture objects retain the original stop-before-next-call behavior.
    Selection never calls them, consumes another iterable, or reports a missing
    parallel field before the original earlier file checks have executed.
    """
    pool = None
    if type(captures) is tuple and all(
            type(item) in (FrozenFileReadBatch, RetainedEvidenceBytes)
            for item in captures):
        for item in captures:
            selected = getattr(item, "parallel", None)
            if type(selected) is CompleteEvidenceReadPool:
                pool = selected
                break
    if pool is None:
        yield
        return
    with pool.ordered_context_boundary():
        yield


class CompleteEvidenceReadPool:
    """Process-owned fresh reads of immutable witnesses, with ordered failures.

    Workers inherit only this construction's admitted immutable witnesses.
    Every boundary still runs the original inventory and complete capture_file
    reader. No context, compiler, native owner, receipt or compiled member is
    admitted in a worker; only these independent read-only file checks run there.
    """
    def __init__(self, trees, workers, *, source_inputs=None, frozen_batches=()):
        from concurrent.futures import ProcessPoolExecutor
        import multiprocessing
        require(type(workers) is int and 2 <= workers <= 4
                and sys.platform == "linux" and threading.active_count() == 1,
                "bounded single-owner Linux evidence readers required")
        require(type(trees) is tuple and len(trees) == 2
                and all(type(tree) is RetainedEvidenceBytes for tree in trees),
                "two complete retained evidence domains required")
        for tree in trees:
            require(tree.parallel is None, "evidence tree already has a read owner")
            tree.recheck()
        self.owner = os.getpid(), threading.get_ident()
        self.trees, self.workers = trees, workers
        self.inputs = tuple((tree.original.root, tree.original.selection, tree.rows) for tree in trees)
        self.readers = tuple((selection.capture_file, selection.capture_file.__code__)
                             for _root, selection, _rows in self.inputs)
        if source_inputs is not None:
            require(type(source_inputs) is tuple and len(source_inputs) == 3
                    and isinstance(source_inputs[0], Path) and source_inputs[0].is_absolute()
                    and type(source_inputs[1]) is type(_read_complete_sources)
                    and type(source_inputs[2]) is tuple
                    and all(type(row) is tuple and len(row) == 3
                            and type(row[1]) is type(_read_complete_sources)
                            and row[1].__code__ is row[2] for row in source_inputs[2])
                    and tuple(row[0] for row in source_inputs[2]) in (
                        ('read_source_member', 'read_regular', 'require', 'identity'),
                        ('read_source_member', 'read_regular', 'require', 'identity',
                         'source_byte_witness', 'source_byte_match')),
                    "explicit complete compiler source reader binding required")
        self.source_inputs = source_inputs
        require(type(frozen_batches) is tuple
                and all(type(batch) is FrozenFileReadBatch for batch in frozen_batches),
                "closed original frozen-file batches required")
        for batch in frozen_batches:
            batch.check_binding()
            require(batch.parallel is None and batch._parallel_bound is None,
                    "original frozen-file batch already has a read owner")
        self.frozen_batches = frozen_batches
        self.frozen_inputs = tuple((batch.reader, batch.rows) for batch in frozen_batches)
        self.path_inputs = tuple(tree.paths for tree in trees)
        # The exact public Runtime reader is attached once before any fork.
        self.runtime_inputs = self._runtime_bound = None
        self._runtime_box = [None]
        self._bound = (self.owner, self.trees, self.workers, self.inputs, self.readers,
                       self.source_inputs, self.frozen_batches, self.frozen_inputs, self.path_inputs,
                       self._runtime_box)
        self.closed, self.active, self.failed, self.started = False, False, False, False
        self._defer = self._defer_bound = None
        self.executor = ProcessPoolExecutor(max_workers=workers,
            mp_context=multiprocessing.get_context("fork"),
            initializer=_initialize_complete_reads,
            initargs=(self.inputs, self.source_inputs, os.getpid(), self.frozen_inputs,
                      self._runtime_box))
        self._executor = self.executor
        for tree in trees:
            tree.parallel = tree._parallel_bound = self
        for batch in frozen_batches:
            batch.parallel = batch._parallel_bound = self

    def check_scope(self):
        require(self.owner == self._bound[0] == (os.getpid(), threading.get_ident())
                and self.trees is self._bound[1] and self.workers == self._bound[2]
                and self.inputs is self._bound[3] and self.readers is self._bound[4]
                and self.source_inputs is self._bound[5]
                and self.frozen_batches is self._bound[6] and self.frozen_inputs is self._bound[7]
                and self.path_inputs is self._bound[8]
                and self._runtime_box is self._bound[9] and type(self._runtime_box) is list
                and len(self._runtime_box) == 1 and self.runtime_inputs is self._runtime_bound
                and self._runtime_box[0] is self.runtime_inputs
                and self.executor is self._executor and self._defer is self._defer_bound
                and not self.closed and not self.failed,
                "complete evidence read pool is not live in its original owner")

    @contextmanager
    def ordered_context_boundary(self):
        """Collect all submitted original checks before returning this boundary.

        Entry intentionally does not move check_scope ahead of an original
        frozen-file binding check. Each original read method retains its own
        parent checks. Only independent file work is queued; no native owner,
        loaded module, source inventory, or context admission runs in a worker.
        """
        require(self._defer is None and self._defer_bound is None,
                "complete evidence context boundaries must not overlap")
        pending = []

        def finish(primary=None):
            first_error = None
            callbacks = tuple(pending)
            pending.clear()
            for complete in callbacks:
                try:
                    complete()
                except BaseException as error:
                    if first_error is None:
                        first_error = error
            if first_error is None:
                first_error = primary
            if first_error is None:
                try:
                    require(self._defer is defer and self._defer_bound is defer,
                            "complete evidence context boundary binding changed")
                    self.check_scope()
                except BaseException as error:
                    first_error = error
            if first_error is not None:
                self.failed = True
                raise first_error

        def defer(complete, submission_error):
            # Retain ownership of already submitted futures before any mutable
            # parent binding can refuse; the original results must be collected.
            pending.append(complete)
            if self._defer is not defer or self._defer_bound is not defer:
                finish(ValueError("complete evidence context boundary binding changed"))
            # An incomplete submission stops parent traversal at the same
            # logical point, after all earlier submitted checks are collected.
            if submission_error is not None:
                finish()

        self._defer = self._defer_bound = defer
        primary = None
        try:
            yield
        except BaseException as error:
            primary = error
        finally:
            try:
                finish(primary)
            finally:
                self._defer = self._defer_bound = None

    def recheck(self, tree, paths):
        self.check_scope()
        deferred = self._defer
        require(not self.active, "complete evidence reads are already active")
        indices = [index for index, item in enumerate(self.trees) if item is tree]
        require(len(indices) == 1, "foreign complete evidence tree")
        index = indices[0]
        root, selection, rows = self.inputs[index]
        reader, code = self.readers[index]
        require(tree.original.root == root and tree.original.selection is selection
                and tree.rows is rows and tree.paths is self.path_inputs[index]
                and selection.capture_file is reader
                and reader.__code__ is code and tree.parallel is self,
                "complete evidence worker input binding changed")
        positions = {path: position for position, path in enumerate(self.path_inputs[index])}
        indices = tuple(positions[str(path)] for path in paths)
        require(len(indices) == len(rows) and len(set(indices)) == len(rows),
                "complete evidence reader inventory differs")
        # Contiguous groups preserve the original first failing path, even when
        # later readers finish first. Every submitted reader is collected.
        count = len(rows)
        parts = self.workers * 8 if count >= self.workers * 8 else self.workers
        groups = tuple((part * count // parts, (part + 1) * count // parts)
                       for part in range(parts))
        futures, first_error, submission_error = [], None, None
        self.active = True
        try:
            if not self.started:
                require(threading.active_count() == 1,
                        "evidence readers must fork before another parent thread starts")
                self.started = True
            for start, stop in groups:
                try:
                    selected = indices[start:stop]
                    futures.append((selected, self.executor.submit(_read_complete_slice, index, selected)))
                except BaseException as error:
                    submission_error = error
                    break
            def complete():
                first_error = None
                for selected, future in futures:
                    try:
                        result = future.result()
                        require(result == (index, selected, len(selected),
                                sum(rows[position][2] for position in selected)),
                                "complete evidence worker did not read its exact domain")
                    except BaseException as error:
                        if first_error is None:
                            first_error = error
                if first_error is None:
                    first_error = submission_error
                if first_error is not None:
                    raise first_error
                self.check_scope()
            if deferred is None:
                complete()
            else:
                deferred(complete, submission_error)
        except BaseException:
            self.failed = True
            raise
        finally:
            self.active = False

    def recheck_frozen(self, batch):
        self.check_scope()
        deferred = self._defer
        require(not self.active, "complete frozen-file reads are already active")
        indices = [index for index, item in enumerate(self.frozen_batches) if item is batch]
        require(len(indices) == 1, "foreign original frozen-file batch")
        index = indices[0]
        reader, rows = self.frozen_inputs[index]
        count = batch.check_binding(defer_witnesses=True)
        require(count > 0, "original frozen-file witness binding changed")
        require(batch.reader is reader and batch.rows is rows and batch.parallel is self,
                "original frozen-file worker input binding changed")
        # Forked workers may hold an older immutable object. Only the parent's
        # currently bound prefix is dispatched; a later witness refusal is
        # reported after every earlier original read and submitted result.
        parts = self.workers * 8 if count >= self.workers * 8 else self.workers
        groups = tuple(tuple(range(part * count // parts,
                                   (part + 1) * count // parts))
                       for part in range(parts))
        futures, first_error, submission_error = [], None, None
        self.active = True
        try:
            if not self.started:
                require(threading.active_count() == 1,
                        "evidence readers must fork before another parent thread starts")
                self.started = True
            for selected in groups:
                try:
                    futures.append((selected, self.executor.submit(
                        _read_complete_frozen_slice, index, selected)))
                except BaseException as error:
                    submission_error = error
                    break
            def complete():
                first_error = None
                for selected, future in futures:
                    try:
                        result = future.result()
                        require(type(result) is tuple and len(result) == 4
                                and type(result[0]) is int and result[0] == index
                                and type(result[1]) is tuple and result[1] == selected
                                and all(type(position) is int for position in result[1])
                                and type(result[2]) is int and result[2] == len(selected)
                                and type(result[3]) is int
                                and result[3] == sum(len(rows[position][2]) for position in selected),
                                "original frozen-file worker omitted or changed a complete read")
                    except BaseException as error:
                        if first_error is None:
                            first_error = error
                if first_error is None:
                    first_error = submission_error
                if first_error is not None:
                    raise first_error
                require(count == len(rows), "original frozen-file witness binding changed")
                self.check_scope()
            if deferred is None:
                complete()
            else:
                deferred(complete, submission_error)
        except BaseException:
            self.failed = True
            raise
        finally:
            self.active = False

    def bind_runtime_sources(self, root, reader, bindings, *, binding_name=None, binding_bytes=None):
        self.check_scope()
        require(not self.started and not self.active and self.runtime_inputs is None,
                "Runtime source reader must be selected once before the first fork")
        require(isinstance(root, Path) and root.is_absolute()
                and root.resolve(strict=True) == root
                and type(reader) is type(_read_complete_sources)
                and type(bindings) is tuple
                and all(type(row) is tuple and len(row) == 3
                        and type(row[1]) is type(_read_complete_sources)
                        and row[1].__code__ is row[2] for row in bindings)
                and tuple(row[0] for row in bindings) in (
                    ("read_runtime_source_member", "read", "require", "pin"),
                    ("read_runtime_source_member", "read", "require", "pin",
                     "source_byte_witness", "source_byte_match"))
                and reader is bindings[0][1]
                and type(binding_name) is str and bool(binding_name)
                and not Path(binding_name).is_absolute() and ".." not in Path(binding_name).parts
                and Path(binding_name).as_posix() == binding_name
                and type(binding_bytes) is int and binding_bytes >= 0,
                "explicit complete Runtime source reader binding required")
        for name, function, code in bindings:
            require(reader.__globals__.get(name) is function and function.__code__ is code,
                    "complete Runtime source reader execution changed")
        self.runtime_inputs = self._runtime_bound = (root, reader, bindings, binding_name, binding_bytes)
        self._runtime_box[0] = self.runtime_inputs
        self.check_scope()

    def read_runtime_sources(self, root, rows, source_bindings, binding_name):
        self.check_scope()
        require(not self.active and self.runtime_inputs is not None,
                "complete Runtime source reads require an idle bound owner")
        self.active = True
        try:
            source_root, reader, bindings, expected_binding_name, binding_bytes = self.runtime_inputs
            require(root == source_root and type(rows) is tuple
                    and type(source_bindings) is dict and type(binding_name) is str
                    and binding_name == expected_binding_name,
                    "complete Runtime source read domain changed")
            for name, function, code in bindings:
                require(reader.__globals__.get(name) is function and function.__code__ is code,
                        "complete Runtime source reader execution changed")
            require(reader is bindings[0][1], "complete Runtime source reader changed")
            groups = tuple(rows[part * len(rows) // self.workers:
                                (part + 1) * len(rows) // self.workers]
                           for part in range(self.workers))
            futures, first_error, submission_error = [], None, None
            if not self.started:
                require(threading.active_count() == 1,
                        "evidence readers must fork before another parent thread starts")
                self.started = True
            for index, group in enumerate(groups):
                try:
                    futures.append((index, group, self.executor.submit(
                        _read_complete_runtime_sources, index, group, source_bindings, binding_name)))
                except BaseException as error:
                    submission_error = error
                    break
            count = 0
            for index, group, future in futures:
                try:
                    result = future.result()
                    require(type(result) is tuple and len(result) == 3
                            and all(type(value) is int for value in result)
                            and result[0] == index and result[1] == len(group)
                            and result[2] >= 0,
                            "complete Runtime source worker omitted a member")
                    # Resolve byte claims only at this original result position.
                    # A later missing binding must not precede an earlier read failure.
                    expected_bytes = sum(binding_bytes if name == binding_name
                                         else source_bindings[name]["bytes"]
                                         for name, _mode, _blob in group)
                    require(result[2] == expected_bytes,
                            "complete Runtime source worker omitted or changed complete bytes")
                    count += result[1]
                except BaseException as error:
                    if first_error is None:
                        first_error = error
            if first_error is None:
                first_error = submission_error
            if first_error is not None:
                raise first_error
            require(count == len(rows), "complete Runtime source worker omitted a member")
            self.check_scope()
        except BaseException:
            self.failed = True
            raise
        finally:
            self.active = False

    def read_sources(self, root, rows, kind_reason, source_reason):
        self.check_scope()
        require(not self.active and self.source_inputs is not None,
                "complete compiler source reads require an idle bound owner")
        source_root, reader, bindings = self.source_inputs
        require(root == source_root and type(rows) is tuple
                and all(type(row) is bytes for row in rows)
                and type(kind_reason) is str and type(source_reason) is str,
                "complete compiler source read domain changed")
        for name, function, code in bindings:
            require(reader.__globals__.get(name) is function and function.__code__ is code,
                    "complete compiler source reader execution changed")
        require(reader is bindings[0][1], "complete compiler source reader changed")
        parts = self.workers * 8 if len(rows) >= self.workers * 8 else self.workers
        groups = tuple(rows[part * len(rows) // parts:(part + 1) * len(rows) // parts]
                       for part in range(parts))
        futures, results, first_error, submission_error = [], [], None, None
        self.active = True
        try:
            if not self.started:
                require(threading.active_count() == 1,
                        "evidence readers must fork before another parent thread starts")
                self.started = True
            for group in groups:
                try:
                    futures.append((len(group), self.executor.submit(
                        _read_complete_sources, group, kind_reason, source_reason)))
                except BaseException as error:
                    submission_error = error
                    break
            for count, future in futures:
                try:
                    result = future.result()
                    require(type(result) is tuple and len(result) == count,
                            "complete compiler source worker omitted a member")
                    results.extend(result)
                except BaseException as error:
                    if first_error is None:
                        first_error = error
            if first_error is None:
                first_error = submission_error
            if first_error is not None:
                raise first_error
            self.check_scope()
            return tuple(results)
        except BaseException:
            self.failed = True
            raise
        finally:
            self.active = False

    def close(self):
        require(self.owner == (os.getpid(), threading.get_ident()),
                "only the original owner may close evidence readers")
        if self.closed:
            return
        require(self._defer is None and self._defer_bound is None,
                "complete evidence context boundary must finish before closing")
        self.closed = True
        self.executor.shutdown(wait=True, cancel_futures=False)


def retain_context_evidence(context):
    captures = tuple(context.captures)
    evidence = [item for item in captures if type(item) in (EvidenceTree, RetainedEvidenceBytes)]
    originals = [item.original if type(item) is RetainedEvidenceBytes else item for item in evidence]
    require(len(evidence) == 2 and {item.root for item in originals}
            == {context.baseline, context.generations},
            "the complete baseline and generation evidence trees are required")
    total = sum(size for item in originals for _identity, size, _expected in item.files.values())
    if total > MAX_RETAINED_EVIDENCE_BYTES:
        require(all(type(item) is EvidenceTree for item in evidence),
                "retained evidence memory policy changed")
        return captures, ("complete-original-digest", total)
    replacement = tuple(
        RetainedEvidenceBytes(item.original if type(item) is RetainedEvidenceBytes else item)
        if type(item) in (EvidenceTree, RetainedEvidenceBytes) else item
        for item in captures)
    return replacement, ("complete-reread-exact-bytes", total)


class CurrentG3Session:
    """One construction's admitted lineage; every request rereads its custody.

    This object contains no compiled-member or PASS cache. Its process, thread,
    output root and exact source tuple are bound once. Closing or failing a
    request permanently revokes it; native owners remain separate processes.
    """
    def __init__(self, context, output_root):
        check_context(context)
        root = Path(output_root).resolve(strict=True)
        require(root.is_dir() and not root.is_relative_to(context.root)
                and not root.is_relative_to(HERE),
                "private construction session root required")
        self.context, self.output_root = context, root
        self.owner = (os.getpid(), threading.get_ident())
        self.inputs = (context.root, context.baseline, context.baseline_sha,
                       context.generations, context.generations_sha)
        self.modules = (context.observer, context.transport, context.selection,
                        context.pipeline, context.chain, context.behavior)
        # The original cold admission also validates this complete Core domain,
        # which is larger than the explicit workspace/driver source snapshot.
        self.cold = context.selection.capture_file(context.baseline / "seed/cold-report.json", 8 << 20)
        self.cold_sources = json.dumps(document(self.cold.raw)["source_manifest"],
                                      sort_keys=True, separators=(",", ":")).encode()
        self.captures = context.captures
        self.evidence_policy = ("original-admission-pending-retention",)
        self._bound = (self.context, self.output_root, self.owner, self.inputs,
                       self.modules, self.cold, self.cold_sources, self.captures, self.evidence_policy)
        self.closed, self.active, self.failed = False, False, False
        self.read_pool = self._read_pool_bound = None
        # Execute every original session refusal before retaining any bytes.
        self.recheck()
        captures, policy = retain_context_evidence(context)
        context.captures = captures
        self.captures, self.evidence_policy = captures, policy
        self._bound = (self.context, self.output_root, self.owner, self.inputs,
                       self.modules, self.cold, self.cold_sources, self.captures, self.evidence_policy)
        self.recheck()

    def check_scope(self):
        require((self.context, self.output_root, self.owner, self.inputs,
                 self.modules, self.cold, self.cold_sources) == self._bound[:7]
                and self.captures is self._bound[7] and self.evidence_policy is self._bound[8]
                and self.context.captures is self.captures
                and self.read_pool is self._read_pool_bound,
                "current G3 construction session binding changed")
        require(self.owner == (os.getpid(), threading.get_ident())
                and not self.closed and not self.failed,
                "current G3 construction session is not live in its original owner")

    def enable_parallel_reads(self, workers, *, source_inputs=None):
        self.check_scope()
        require(type(workers) is int and 2 <= workers <= 4
                and not self.active and self.read_pool is None,
                "read workers require a fresh idle construction session")
        trees = tuple(item for item in self.captures if type(item) is RetainedEvidenceBytes)
        # The original size policy is selected before any read failure. Domains
        # above the retention bound continue using their original digest reader.
        if not trees:
            require(self.evidence_policy[0] == "complete-original-digest",
                    "complete original evidence policy required")
            return
        captures, batches = frozen_file_batches(self.captures, self.context.selection)
        pool = CompleteEvidenceReadPool(trees, workers, source_inputs=source_inputs,
                                        frozen_batches=batches)
        self.read_pool = self._read_pool_bound = pool
        self.context.captures = self.captures = captures
        self._bound = (self.context, self.output_root, self.owner, self.inputs,
                       self.modules, self.cold, self.cold_sources, self.captures, self.evidence_policy)

    def recheck(self):
        self.check_scope()
        context = self.context
        admitted = bootstrap(context.root, self.output_root)
        require(admitted == (context.root, *self.modules),
                "current G3 construction import or original budget selection changed")
        check_context(context)
        self.cold.recheck()
        from tools.build_hia_json_preflight import current_sources
        require(json.dumps(current_sources(), sort_keys=True, separators=(",", ":")).encode()
                == self.cold_sources,
                "cold qualification source identity does not match current source")

    @contextmanager
    def request(self):
        self.check_scope()
        require(not self.active, "current G3 construction request is already active")
        self.active = True
        try:
            yield self
            self.check_scope()
        except BaseException:
            self.failed = True
            raise
        finally:
            self.active = False

    def admit(self, compiler_root, baseline, baseline_sha, generations, generations_sha, output):
        self.check_scope()
        require(self.active, "current G3 construction request must own its session")
        expected = (Path(compiler_root).resolve(strict=True),
                    Path(baseline).resolve(strict=True), baseline_sha,
                    Path(generations).resolve(strict=True), generations_sha)
        require(expected == self.inputs, "current G3 construction request lineage differs")
        output = Path(output).resolve(strict=True)
        require(output != self.output_root and output.is_relative_to(self.output_root),
                "current G3 construction request escaped its output root")
        self.recheck()
        return self.context

    def close(self):
        self.closed = True
        if self.read_pool is not None:
            pending = sys.exc_info()[1]
            try:
                self.read_pool.close()
            except BaseException as error:
                if pending is None:
                    raise
                pending.add_note("evidence reader shutdown also failed: " + repr(error))


def current_context(compiler_root, baseline, baseline_sha, generations, generations_sha,
                    output, session=None):
    if session is None:
        return CurrentG3(compiler_root, baseline, baseline_sha, generations, generations_sha, output)
    require(type(session) is CurrentG3Session,
            "actual current G3 construction session required")
    return session.admit(compiler_root, baseline, baseline_sha, generations, generations_sha, output)


def validate_child(observed, request, request_raw, observer):
    require(type(observed) is dict and observed["schema"] == CHILD_SCHEMA
            and observed["status"] == STATUS and observed["error"] is None
            and observed["request_sha256"] == digest(request_raw)
            and all(observed[key] == request[key] for key in BINDING_FIELDS)
            and observed["retained_inputs_unchanged"] is True
            and observed["target_image_loaded"] is False and observed["target_image_executed"] is False
            and type(observed["completed_native_calls"]) is int
            and observed["completed_native_calls"] == len(observed["observations"]) == 2 * request["parts"] + 2,
            "complete current-G3 child input/count/custody binding differs")

def reconcile_compile(folder, observed, selected, workspace, observer, transport, selection, behavior):
    from experiments.hia_compiler_owners_modular.run_recursive_bool_behavior import check_slots
    from experiments.hia_compiler_owners_modular.bool_products import reconcile_compiled_result
    metadata = document(selected)["owners"]
    calls = behavior.call_selection(selection, {row["role"]: row["image_sha256"] for row in metadata})
    mutable = observer.reconcile_mutable_files(folder, observed, calls)
    check_slots(observed, selected, observer)
    products = reconcile_compiled_result(folder, observed, calls, transport, "f0", workspace)
    return mutable, products

def admit_consumer(context, folder, expected_sha, *, require_slot_abi=True):
    """Return the exact internal-slot image, original ABI and recheckable captures."""
    check_context(context)
    require(check_digest(expected_sha), "explicit consumer report digest required")
    folder = Path(folder).resolve(strict=True)
    observer, selection = context.observer, context.selection
    captures = [EvidenceTree(folder, selection)]
    def take(name, limit):
        value = selection.capture_file(folder / name, limit)
        captures.append(value)
        return value
    report_file = take("report.json", 2 << 20)
    require(digest(report_file.raw) == expected_sha, "selected consumer report differs")
    report = document(report_file.raw)
    request_file, child_file = take("request.json", 65536), take("native-result.json", 2 << 20)
    request, observed = document(request_file.raw), document(child_file.raw)
    validate_request(request, context.root)
    validate_child(observed, request, request_file.raw, observer)
    require(report["schema"] == REPORT_SCHEMA and report["status"] == STATUS
            and report["source_root"] == str(context.root) and report["driver_root"] == str(HERE)
            and report["whole_product_native_complete"] is False
            and report["ordinary_compiler_profile_changed"] is False
            and report["child"] == observed
            and report["request_sha256"] == digest(request_file.raw)
            and report["native_report_sha256"] == digest(child_file.raw)
            and all(report[key] == request[key] for key in BINDING_FIELDS)
            and report["baseline_chain_report_sha256"] == context.baseline_sha
            and report["generations_report_sha256"] == context.generations_sha
            and report["budgets_per_owned_process"] == BUDGETS
            and report["target_image_loaded"] is False and report["target_image_executed"] is False
            and report["classic_six_argument_entry_provided"] is False
            and report["completed_native_calls"] == observed["completed_native_calls"],
            "current consumer original report differs")
    tail = captured_driver_command("run_current_consumer.py",
        ["--compiler-root", str(context.root), "--child", str(folder / "request.json"),
         "--request-sha256", digest(request_file.raw)],
        capture_driver_files(context.driver_pins, observer, selection))[3:]
    captures.extend(bind_owner(folder, report["owner"], observer, selection, command_tail=tail))
    for name, expected in context.handoff().items():
        bound = observer.MAX_PIN_BYTES if name == "source-map.json" else 8 << 20
        require(take(name, bound).raw == expected, "current consumer actual predecessor handoff differs: " + name)
    source, workspace, facts = take("input.hepta", LIMIT), take("workspace.json", 8 << 20), take("partition.json", 2 << 20)
    require(digest(source.raw) == request["source_sha256"]
            and digest(workspace.raw) == request["workspace_sha256"]
            and digest(facts.raw) == request["partition_sha256"],
            "retained complete consumer bytes differ")
    from experiments.hia_compiler_owners_modular import run_bool_consumer as consumer
    exact_workspace, exact_facts = consumer.partition(source.raw, request["namespace"], request["parts"])
    require((workspace.raw, facts.raw) == (exact_workspace, exact_facts),
            "complete original consumer source no longer derives its workspace")
    consumer.bind_partition(workspace.raw, facts.raw, request["namespace"], request["parts"])
    mutable, products = reconcile_compile(folder, observed, context.selected, workspace.raw,
        observer, context.transport, selection, context.behavior)
    require(report["mutable_files_reconciled"] == mutable
            and report["native_products_bound_to_actual_outputs"] == products,
            "consumer original product reconciliation differs")
    image, linked, descriptor = take("compiled.elf", LIMIT), take("compiled.linked", 8 << 20), take("compiled.abi", 65536)
    abi = observed["result"]["entry"]
    require(abi == report["entry"] and abi["image_sha256"] == digest(image.raw)
            and abi["payload_sha256"] == digest(linked.raw)
            and abi["descriptor_sha256"] == digest(descriptor.raw)
            and report["linked_image_sha256"] == digest(image.raw)
            and report["linked_payload_sha256"] == digest(linked.raw),
            "actual consumer image, payload and ABI descriptor differ")
    if require_slot_abi:
        from experiments.hia_compiler_owners_modular import generate_slot_bridge as bridge
        require(abi["parameters"] == ["readbuf", "mutbuf", "mutbuf"] and abi["returns"] == ["u32"]
                and abi["effects"] == ["read", "write", "trap"]
                and 256 <= len(image.raw) <= bridge.MAX_IMAGE_BYTES
                and type(abi["callable_offset"]) is int and 256 <= abi["callable_offset"] <= len(image.raw) - 13,
                "exact three-buffer/u32 slot target ABI required")
    for item in captures:
        item.recheck()
    context.recheck()
    return image.raw, abi, (context, *captures)

def packer_metadata(report, report_sha):
    return {"role": "slot_packer", "kind": "modular_successor",
        "image_sha256": report["entry"]["image_sha256"],
        "image_bytes": report["child"]["result"]["linked_image_bytes"],
        "entry_offset": report["entry"]["callable_offset"],
        "source_sha256": report["source_sha256"], "origin_report_sha256": report_sha,
        "workspace_sha256": report["workspace_sha256"]}

def packed_bytes(target, abi, bridge):
    require(type(target) is bytes and 256 <= len(target) <= bridge.MAX_IMAGE_BYTES,
            "complete bounded admitted target required")
    prefix, hole = bridge.template()
    prefix = bytearray(prefix)
    struct.pack_into("<I", prefix, hole, bridge.PREFIX_BYTES + abi["callable_offset"] - hole - 4)
    return bytes(prefix) + target

def reconcile_packer(folder, observed, request, packed, selected, packer_abi, suite, observer, selection, behavior):
    require(observed["schema"] == BRIDGE_CHILD_SCHEMA and observed["status"] == BRIDGE_STATUS
            and observed["error"] is None and observed["retained_inputs_unchanged"] is True
            and observed["target_image_loaded"] is False and observed["target_image_executed"] is False
            and observed["completed_native_calls"] == len(observed["observations"]) == len(suite) == 25
            and observed["outcomes"] == [{"name": name, "result": result, "output_capacity": capacity}
                for name, _raw, capacity, result in suite]
            and all(observed[key] == request[key] for key in (
                "source_map_sha256", "driver_source_map_sha256", "baseline_chain_report_sha256",
                "generations_report_sha256", "consumer_report_sha256", "packer_report_sha256",
                "packer_selection_sha256", "bridge_source_sha256", "target_image_sha256", "packet_sha256")),
            "complete source-packer child lineage and all 25 outcomes required")
    metadata = document(selected)
    calls = behavior.call_selection(selection, {"slot_packer": metadata["image_sha256"]})
    count = observer.reconcile_mutable_files(folder, observed, calls)
    captures = []
    for index, (row, case) in enumerate(zip(observed["observations"], suite, strict=True)):
        name, raw, capacity, wanted = case
        output = selection.capture_file(folder / row["output_storage"], LIMIT + 32)
        workspace = selection.capture_file(folder / row["workspace_storage"], LIMIT + 32)
        source = selection.capture_file(folder / ("call-" + str(index).zfill(3) + ".input.bin"), LIMIT)
        expected = packed + b"\xa5" * (capacity - wanted) if wanted < 0xfffffffe else b"\xa5" * capacity
        require(row["sequence"] == index and row["role"] == "slot_packer"
                and row["owner_selection_sha256"] == digest(selected)
                and row["entry_offset"] == packer_abi["callable_offset"] and row["C_status"] == 0
                and row["ABI"] == "three-logical-16-byte-slots-and-result"
                and row["RAX_meaning"] == "C_wrapper_status"
                and all(row[key] is True for key in ("Core_result_zero_extended_u32",
                    "slots_unchanged", "result_slot_guards_unchanged", "actual_backings_disjoint"))
                and row["source_sha256"] == digest(raw) and row["source_bytes"] == len(raw)
                and source.raw == raw and row["output_bytes"] == capacity
                and row["workspace_bytes"] == LIMIT
                and row["output_initial_sha256"] == digest(b"\xa5" * capacity)
                and row["workspace_initial_sha256"] == digest(bytes(LIMIT))
                and workspace.raw[16:-16] == bytes(LIMIT)
                and row["core_u32"] == wanted and output.raw[16:-16] == expected,
                "source-packer control differs from its actual guarded bytes: " + name)
        captures.extend((output, workspace, source))
    for item in captures:
        item.recheck()
    return count, tuple(captures)

def admit_bridge(context, folder, expected_sha, consumer_folder, consumer_sha, packer_folder, packer_sha):
    """Return classic entry-zero bytes, original f0/lineage metadata and captures."""
    check_context(context)
    target, abi, consumer_captures = admit_consumer(context, consumer_folder, consumer_sha)
    packer, packer_abi, packer_captures = admit_consumer(context, packer_folder, packer_sha)
    folder, packer_folder = Path(folder).resolve(strict=True), Path(packer_folder).resolve(strict=True)
    observer, selection = context.observer, context.selection
    from experiments.hia_compiler_owners_modular import generate_slot_bridge as bridge
    from experiments.hia_compiler_owners_modular.run_source_slot_bridge import cases
    captures = [*consumer_captures, *packer_captures, EvidenceTree(folder, selection)]
    def take(name, limit):
        value = selection.capture_file(folder / name, limit)
        captures.append(value)
        return value
    report_file, request_file, child_file = take("bridge.json", 2 << 20), take("request.json", 65536), take("native-result.json", 2 << 20)
    report, request, observed = map(document, (report_file.raw, request_file.raw, child_file.raw))
    validate_bridge_request(request, context.root)
    require(check_digest(expected_sha) and digest(report_file.raw) == expected_sha
            and report["schema"] == BRIDGE_REPORT_SCHEMA and report["status"] == BRIDGE_STATUS
            and report["child"] == observed
            and report["request_sha256"] == digest(request_file.raw) == observed["request_sha256"]
            and report["native_report_sha256"] == digest(child_file.raw)
            and all(report[key] == request[key] for key in BRIDGE_BINDING_FIELDS)
            and report["source_root"] == str(context.root) and report["driver_root"] == str(HERE)
            and report["whole_product_native_complete"] is False
            and request["schema"] == BRIDGE_REQUEST_SCHEMA and request["source_root"] == str(context.root)
            and request["driver_root"] == str(HERE) and request["budgets"] == BUDGETS
            and report["budgets_per_owned_process"] == BUDGETS
            and request["baseline_chain_report_sha256"] == context.baseline_sha
            and request["generations_report_sha256"] == context.generations_sha
            and request["consumer_report_sha256"] == consumer_sha and request["packer_report_sha256"] == packer_sha
            and report["target_image_loaded"] is False and report["target_image_executed"] is False,
            "current source bridge original lineage/report differs")
    tail = captured_driver_command("run_current_source_slot_bridge.py",
        ["--compiler-root", str(context.root), "--child", str(folder / "request.json"),
         "--request-sha256", digest(request_file.raw)],
        capture_driver_files(context.driver_pins, observer, selection))[3:]
    captures.extend(bind_owner(folder, report["owner"], observer, selection, command_tail=tail))
    require(take("source-map.json", observer.MAX_PIN_BYTES).raw == context.pins
            and take("driver-source-map.json", 65536).raw == context.driver_pins,
            "bridge compiler/driver source inventory differs")
    origin = selection.capture_file(packer_folder / "report.json", 2 << 20)
    captures.append(origin)
    packer_report = document(origin.raw)
    selected = observer.canonical(packer_metadata(packer_report, packer_sha))
    require(take("packer-origin-report.json", 2 << 20).raw == origin.raw
            and digest(packer) == request["packer_image_sha256"]
            and take("packer.selected.bin", LIMIT).raw == packer
            and take("packer-selection.json", 65536).raw == selected
            and digest(selected) == request["packer_selection_sha256"],
            "source bridge actual packer product/selection differs")
    source, metadata = bridge.document()
    packer_input = selection.capture_file(packer_folder / "input.hepta", LIMIT)
    captures.append(packer_input)
    require(take("slot_bridge.hepta", LIMIT).raw == source
            and document(take("slot_bridge.json", 65536).raw) == metadata
            and digest(take("slot_bridge.json", 65536).raw) == request["bridge_metadata_sha256"]
            and packer_report["source_sha256"] == digest(source)
            and packer_input.raw == source
            and request["bridge_source_sha256"] == digest(source),
            "complete source-compiled HIA packer required")
    packet = struct.pack("<4Q", bridge.MAGIC, 1, len(target), abi["callable_offset"]) + target
    require(take("input.packet", LIMIT + 32).raw == packet
            and request["packet_sha256"] == digest(packet)
            and request["target_image_sha256"] == digest(target)
            and request["target_image_bytes"] == len(target)
            and request["target_entry_offset"] == abi["callable_offset"],
            "bridge target does not equal its admitted complete consumer")
    packed = take("consumer.classic.bin", LIMIT)
    require(packed.raw == packed_bytes(target, abi, bridge)
            and report["image_sha256"] == digest(packed.raw) and report["image_bytes"] == len(packed.raw)
            and report["classic_entry_offset"] == 0 and report["completed_native_calls"] == 25
            and report["all_target_image_bytes_preserved"] is True
            and report["actual_HIA_packer_emitted_prefix_and_copy"] is True,
            "published classic image is not the actual complete prefix and target")
    count, mutable_captures = reconcile_packer(folder, observed, request, packed.raw, selected,
        packer_abi, cases(packet, bridge), observer, selection, context.behavior)
    require(report["owned_mutable_files_reconciled"] == count, "bridge original mutable file count differs")
    captures.extend(mutable_captures)
    for item in captures:
        item.recheck()
    context.recheck()
    consumer_origin = selection.capture_file(Path(consumer_folder).resolve(strict=True) / "report.json", 2 << 20)
    require(digest(consumer_origin.raw) == consumer_sha, "consumer origin changed before ABI publication")
    captures.append(consumer_origin)
    consumer_report = document(consumer_origin.raw)
    metadata = {"classic_entry_offset": 0,
        "classic_parameters": ["pointer", "u64", "pointer", "u64", "pointer", "u64"],
        "original_f0_ABI": abi, "source_sha256": consumer_report["source_sha256"],
        "workspace_sha256": consumer_report["workspace_sha256"],
        "partition_sha256": consumer_report["partition_sha256"],
        "consumer_report_sha256": consumer_sha, "packer_report_sha256": packer_sha,
        "bridge_report_sha256": expected_sha, "image_sha256": digest(packed.raw),
        "baseline_chain_report_sha256": context.baseline_sha,
        "generations_report_sha256": context.generations_sha,
        "compiler_selection_sha256": digest(context.selected), "driver_source_map_sha256": digest(context.driver_pins),
        "all_160_predecessor_calls_admitted": True, "target_executed_by_admission": False}
    return packed.raw, metadata, (context, *captures)

