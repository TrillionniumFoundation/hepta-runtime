"""Linux x86-64 identity regressions using harmless constant-return ELF files.

These tests do not rebuild or rerun the recorded HIA arithmetic qualification.
Each case runs in a fresh process because dlopen and the descriptor cache live
for the process lifetime. A C compiler is an explicit fixture prerequisite.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

C_SOURCE = """#include <stdint.h>
uint64_t ndu_eprocess_initial(uint64_t a,uint64_t b,uint64_t c,uint64_t d) { return MARKER; }
uint64_t ndu_eprocess_step(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f) { return MARKER; }
uint64_t ndu_eprocess_status(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e) { return 0; }
"""

CHILD = r"""
import concurrent.futures
import ctypes
import errno
import fcntl
import gc
import hashlib
import json
import mmap
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
from unittest import mock

source, first, second, action = sys.argv[1:]
sys.path.insert(0, source)
import eprocess_native as native
from eprocess_reference import Config, DomainError
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def descriptors():
    return len(os.listdir("/proc/self/fd"))
with tempfile.TemporaryDirectory(prefix="ndu-loader-case-") as folder:
    selected = Path(folder) / "selected.so"
    replacement = Path(folder) / "replacement.so"
    original = Path(first).read_bytes()
    changed = Path(second).read_bytes()
    selected.write_bytes(original)
    replacement.write_bytes(changed)
    expected = sha(original)
    real_cdll = ctypes.CDLL
    loads = []
    observations = {}
    def tracked_load(name, *args, **kwargs):
        loads.append(str(name))
        return real_cdll(name, *args, **kwargs)
    def kernel(digest=expected):
        return native.NativeKernel(selected, digest)
    def marker(value):
        return value.initial(Config(1, 0, 8, 1))
    def refusal(expected_code, operation):
        try:
            operation()
        except DomainError as error:
            assert str(error) == expected_code, str(error)
            observations["refusal"] = str(error)
        else:
            raise AssertionError("expected refusal was not raised")

    before = descriptors()
    with mock.patch.object(ctypes, "CDLL", side_effect=tracked_load):
        if action in ("replace", "overwrite", "unlink"):
            def mutate_at_load(name, *args, **kwargs):
                if action == "replace":
                    os.replace(replacement, selected)
                elif action == "overwrite":
                    selected.write_bytes(changed)
                else:
                    selected.unlink()
                observations["loaded_snapshot_sha256"] = sha(Path(name).read_bytes())
                observations["source_exists_after_mutation"] = selected.exists()
                if selected.exists():
                    observations["source_sha256_after_mutation"] = sha(selected.read_bytes())
                return tracked_load(name, *args, **kwargs)
            with mock.patch.object(ctypes, "CDLL", side_effect=mutate_at_load):
                value = kernel()
            observations["marker"] = marker(value)
            assert marker(value) == 17
            assert observations["loaded_snapshot_sha256"] == expected
            assert len(loads) == 1



        elif action == "path_spelling":
            fd = os.memfd_create("loader-path-spelling-control", os.MFD_CLOEXEC)
            try:
                os.write(fd, original)
                prefix = "/proc/self/fd/"
                vectors = {"0" * 64, "f" * 64, expected, sha(changed)}
                vectors.update(format(1 << bit, "064x") for bit in range(256))
                assert len(vectors) == 260
                names = set()
                for digest in vectors:
                    name = native._loader_path(fd, digest)
                    assert name.startswith(prefix) and name.endswith("/" + str(fd))
                    assert len(name.encode()) <= 792
                    rest = name[len(prefix):]
                    bits = []
                    for _ in range(256):
                        if rest.startswith("./"):
                            bits.append("0")
                            rest = rest[2:]
                        elif rest.startswith("/./"):
                            bits.append("1")
                            rest = rest[3:]
                        else:
                            raise AssertionError("unrecognized digest codeword")
                    assert rest == str(fd)
                    assert format(int("".join(bits), 2), "064x") == digest
                    names.add(name)
                assert len(names) == len(vectors)
                directory = os.stat(prefix)
                identity = (directory.st_dev, directory.st_ino)
                step_checks = 0
                for digest in ("0" * 64, "f" * 64, expected):
                    name = native._loader_path(fd, digest)
                    cursor = prefix
                    # Every actual nonempty component is ".", not "..".
                    for component in name[len(prefix):].split("/")[:-1]:
                        assert component in ("", ".")
                        cursor += component + "/"
                        current = os.stat(cursor)
                        assert (current.st_dev, current.st_ino) == identity
                        step_checks += 1
                    target = os.stat(name)
                    held = os.fstat(fd)
                    assert (target.st_dev, target.st_ino) == (held.st_dev, held.st_ino)
                    assert Path(name).read_bytes() == original
                maximum = native._loader_path(0x7FFFFFFF, "f" * 64)
                assert len(maximum.encode()) == 792
                assert len(maximum) < os.pathconf(prefix, "PC_PATH_MAX")
                observations.update({"digest_vectors": len(vectors),
                                     "unique_names": len(names),
                                     "directory_component_checks": step_checks,
                                     "maximum_loader_path_bytes": len(maximum)})
            finally:
                os.close(fd)
            assert not loads and descriptors() == before

        elif action == "path_domain":
            for bad_fd in (-1, 0x80000000, True, 1.0, "3", None):
                refusal("NATIVE_ARTIFACT_LOADER_PATH_DOMAIN",
                        lambda value=bad_fd: native._loader_path(value, expected))
            for bad_digest in ("A" * 64, "g" * 64, "0" * 63, "0" * 65,
                               "  " + "0" * 62, None, 17):
                refusal("NATIVE_ARTIFACT_LOADER_PATH_DOMAIN",
                        lambda value=bad_digest: native._loader_path(3, value))
            observations["rejected_fd_values"] = 6
            observations["rejected_digest_values"] = 7
            assert not loads and descriptors() == before

        elif action == "other_libc":
            with mock.patch.object(native.platform, "libc_ver", return_value=("musl", "fixture")):
                refusal("NATIVE_PLATFORM_REQUIRES_LINUX_X86_64_GLIBC", kernel)
            assert not loads and descriptors() == before

        elif action == "foreign_prior_alias":
            old_fd = os.memfd_create("harmless-unrelated-loader", os.MFD_CLOEXEC)
            os.write(old_fd, original)
            old_name = "/proc/self/fd/" + str(old_fd)
            old_library = real_cdll(old_name)
            old_library.ndu_eprocess_initial.argtypes = [ctypes.c_uint64] * 4
            old_library.ndu_eprocess_initial.restype = ctypes.c_uint64
            os.close(old_fd)
            selected.write_bytes(changed)
            value = kernel(sha(changed))
            observations.update({
                "preexisting_loader_path": old_name,
                "new_loader_path": value.library._name,
                "preexisting_marker": int(old_library.ndu_eprocess_initial(1, 0, 8, 1)),
                "new_marker": marker(value)})
            assert int(value.library._name.rsplit("/", 1)[1]) == old_fd
            assert value.library._name != old_name
            assert observations["preexisting_marker"] == 17
            assert observations["new_marker"] == 29
            assert sha(Path(value.library._name).read_bytes()) == sha(changed)
            assert descriptors() == before + 1

        elif action == "seals":
            def inspect_at_load(name, *args, **kwargs):
                assert str(name).startswith("/proc/self/fd/")
                fd = int(str(name).rsplit("/", 1)[1])
                # Independent Linux x86-64 UAPI expectations: GET_SEALS=1034.
                observations["seal_bits"] = fcntl.fcntl(fd, 1034)
                assert observations["seal_bits"] & 0xF == 0xF
                assert not os.get_inheritable(fd)
                mutations = {
                    "write": lambda: os.pwrite(fd, b"X", 0),
                    "grow": lambda: os.ftruncate(fd, len(original) + 1),
                    "shrink": lambda: os.ftruncate(fd, len(original) - 1),
                    "shared_writable_map": lambda: mmap.mmap(
                        fd, len(original), flags=mmap.MAP_SHARED, prot=mmap.PROT_WRITE),
                }
                refused = {}
                for label, operation in mutations.items():
                    try:
                        changed_mapping = operation()
                    except OSError as error:
                        assert error.errno == errno.EPERM, (label, error)
                        refused[label] = error.errno
                    else:
                        if hasattr(changed_mapping, "close"):
                            changed_mapping.close()
                        raise AssertionError("sealed mutation succeeded: " + label)
                observations["mutation_errno"] = refused
                observations["loaded_snapshot_sha256"] = sha(Path(name).read_bytes())
                assert observations["loaded_snapshot_sha256"] == expected
                return tracked_load(name, *args, **kwargs)
            with mock.patch.object(ctypes, "CDLL", side_effect=inspect_at_load):
                value = kernel()
            assert marker(value) == 17

        elif action == "wrong_hash":
            refusal("NATIVE_ARTIFACT_SHA_MISMATCH", lambda: kernel("0" * 64))
            assert not loads and descriptors() == before

        elif action == "memfd_unavailable":
            with mock.patch.object(os, "memfd_create", side_effect=OSError(errno.ENOSYS, "fixture")):
                refusal("NATIVE_IMMUTABLE_LOAD_UNAVAILABLE", kernel)
            assert not loads and descriptors() == before

        elif action in ("seal_error", "incomplete_seals"):
            real_fcntl = fcntl.fcntl
            def fail_seal(fd, command, *args):
                if action == "seal_error" and command == 1033:
                    raise OSError(errno.EPERM, "fixture seal refusal")
                if action == "incomplete_seals" and command == 1034:
                    return 0
                return real_fcntl(fd, command, *args)
            code = ("NATIVE_IMMUTABLE_LOAD_FAILED" if action == "seal_error"
                    else "NATIVE_ARTIFACT_SEALS_INCOMPLETE")
            with mock.patch.object(fcntl, "fcntl", side_effect=fail_seal):
                refusal(code, kernel)
            assert not loads and descriptors() == before

        elif action in ("short_writes", "zero_write"):
            real_write = os.write
            writes = []
            def write_control(fd, raw):
                writes.append(len(raw))
                return 0 if action == "zero_write" else real_write(fd, raw[:7])
            with mock.patch.object(os, "write", side_effect=write_control):
                if action == "zero_write":
                    refusal("NATIVE_IMMUTABLE_LOAD_FAILED", kernel)
                else:
                    value = kernel()
            observations["write_calls"] = len(writes)
            if action == "zero_write":
                assert len(writes) == 1 and not loads and descriptors() == before
            else:
                assert len(writes) > 1 and marker(value) == 17
                assert sha(Path(loads[0]).read_bytes()) == expected

        elif action == "readback_corruption":
            real_read = os.read
            def wrong_read(fd, size):
                raw = real_read(fd, size)
                return bytes([raw[0] ^ 1]) + raw[1:] if raw else raw
            with mock.patch.object(os, "read", side_effect=wrong_read):
                refusal("NATIVE_ARTIFACT_SNAPSHOT_MISMATCH", kernel)
            assert not loads and descriptors() == before

        elif action == "loader_error":
            def failed_load(name, *args, **kwargs):
                loads.append(str(name))
                raise OSError("fixture loader rejection")
            with mock.patch.object(ctypes, "CDLL", side_effect=failed_load):
                refusal("NATIVE_IMMUTABLE_LOAD_FAILED", kernel)
            assert len(loads) == 1 and descriptors() == before

        elif action == "cache_lifetime":
            first_kernel = kernel()
            retained_function = first_kernel.raw_initial
            first_path = first_kernel.library._name
            del first_kernel
            gc.collect()
            os.replace(replacement, selected)
            second_kernel = kernel(sha(changed))
            second_path = second_kernel.library._name
            selected.write_bytes(original)
            again = kernel()
            observations.update({
                "first_path": first_path, "second_path": second_path,
                "retained_first_marker": int(retained_function(1, 0, 8, 1)),
                "second_marker": marker(second_kernel), "same_hash_marker": marker(again)})
            assert first_path != second_path
            assert observations["retained_first_marker"] == observations["same_hash_marker"] == 17
            assert observations["second_marker"] == 29 and len(loads) == 2
            assert descriptors() == before + 2
            assert again.library._name == first_path
            assert sha(Path(first_path).read_bytes()) == expected

        elif action == "concurrent_cache":
            barrier = threading.Barrier(8)
            def one():
                barrier.wait(timeout=10)
                return marker(kernel())
            def delayed_load(name, *args, **kwargs):
                time.sleep(0.02)
                return tracked_load(name, *args, **kwargs)
            with mock.patch.object(ctypes, "CDLL", side_effect=delayed_load):
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    values = list(pool.map(lambda _: one(), range(8)))
            observations["markers"] = values
            assert values == [17] * 8 and len(loads) == 1
            assert descriptors() == before + 1

        elif action == "cached_hash_rechecked":
            original_kernel = kernel()
            selected.write_bytes(changed)
            refusal("NATIVE_ARTIFACT_SHA_MISMATCH", kernel)
            assert marker(original_kernel) == 17 and len(loads) == 1
            assert descriptors() == before + 1

        elif action == "platform":
            with mock.patch.object(sys, "platform", "darwin"):
                refusal("NATIVE_PLATFORM_REQUIRES_LINUX_X86_64_GLIBC", kernel)
            assert not loads and descriptors() == before

        elif action == "cache_publication_failure":
            class RejectPublication(dict):
                def __setitem__(self, key, value):
                    raise MemoryError("fixture cache publication refusal")
            with mock.patch.object(native, "_PINNED_LIBRARIES", RejectPublication()):
                try:
                    kernel()
                except MemoryError:
                    pass
                else:
                    raise AssertionError("cache publication unexpectedly succeeded")
            failed_path = loads[0]
            assert Path(failed_path).read_bytes() == original
            os.replace(replacement, selected)
            value = kernel(sha(changed))
            assert marker(value) == 29 and value.library._name != failed_path
            assert descriptors() == before + 2
            observations["failed_load_path_still_pinned"] = failed_path

        else:
            raise AssertionError("unknown action")
    print(json.dumps({
        "action": action, "status": "PASS", "expected_sha256": expected,
        "source_sha256": {
            name: sha((Path(source) / name).read_bytes()) for name in
            ("eprocess_native.py", "eprocess_reference.py")},
        "descriptor_count_before": before, "descriptor_count_after": descriptors(),
        "loader_arguments": loads, "observations": observations}), flush=True)
"""

OBSERVATIONS = []
FIXTURES = {}


class NativeLoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != "linux" or platform.machine() != "x86_64":
            raise RuntimeError("loader tests require Linux x86-64")
        compiler = shutil.which("cc")
        if compiler is None:
            raise RuntimeError("loader tests require an existing C compiler")
        cls.temporary = tempfile.TemporaryDirectory(prefix="ndu-loader-fixtures-")
        cls.addClassCleanup(cls.temporary.cleanup)
        folder = Path(cls.temporary.name)
        source = folder / "harmless_same_abi.c"
        source.write_text(C_SOURCE)
        cls.binaries = []
        for marker in (17, 29):
            binary = folder / ("marker-" + str(marker) + ".so")
            argv = [compiler, "-shared", "-fPIC", "-O2", "-nostdlib",
                    "-Wl,--build-id=none", "-DMARKER=" + str(marker),
                    str(source), "-o", str(binary)]
            result = subprocess.run(argv, capture_output=True, timeout=20)
            if result.returncode:
                raise RuntimeError(result.stderr.decode())
            cls.binaries.append(binary)
            raw = binary.read_bytes()
            FIXTURES[str(marker)] = {
                "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "compiler": compiler, "argv": argv, "exit_code": result.returncode}

    def run_case(self, name):
        argv = [sys.executable, "-B", "-c", CHILD, str(Path(__file__).parent),
                *map(str, self.binaries), name]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        observation = json.loads(result.stdout)
        OBSERVATIONS.append(observation)
        self.assertEqual(observation["status"], "PASS")
        return observation

    def test_hashed_bytes_survive_path_replacement(self):
        self.run_case("replace")

    def test_hashed_bytes_survive_same_inode_overwrite(self):
        self.run_case("overwrite")

    def test_hashed_bytes_survive_source_unlink(self):
        self.run_case("unlink")

    def test_digest_names_decode_uniquely_and_never_leave_procfd_directory(self):
        self.run_case("path_spelling")

    def test_loader_path_fd_and_digest_domains_are_closed(self):
        self.run_case("path_domain")

    def test_unqualified_libc_is_refused_without_loading(self):
        self.run_case("other_libc")

    def test_preexisting_plain_procfd_alias_cannot_substitute_another_image(self):
        self.run_case("foreign_prior_alias")

    def test_kernel_rejects_write_resize_and_shared_writable_mapping(self):
        self.run_case("seals")

    def test_wrong_hash_precedes_loader_and_descriptor_allocation(self):
        self.run_case("wrong_hash")

    def test_missing_memfd_support_has_no_path_fallback(self):
        self.run_case("memfd_unavailable")

    def test_seal_failure_closes_unloaded_descriptor(self):
        self.run_case("seal_error")

    def test_incomplete_seals_prevent_loader(self):
        self.run_case("incomplete_seals")

    def test_partial_writes_retain_complete_authenticated_bytes(self):
        self.run_case("short_writes")

    def test_zero_progress_write_refuses_without_leaking(self):
        self.run_case("zero_write")

    def test_sealed_readback_mismatch_prevents_loader(self):
        self.run_case("readback_corruption")

    def test_loader_failure_closes_unloaded_descriptor(self):
        self.run_case("loader_error")

    def test_gc_and_path_reuse_preserve_distinct_loaded_identities(self):
        self.run_case("cache_lifetime")

    def test_concurrent_same_hash_loads_once_and_retains_one_descriptor(self):
        self.run_case("concurrent_cache")

    def test_cache_hit_still_requires_fresh_matching_input(self):
        self.run_case("cached_hash_rechecked")

    def test_other_platforms_are_refused_without_loading(self):
        self.run_case("platform")

    def test_failed_cache_publication_cannot_recycle_loaded_path(self):
        self.run_case("cache_publication_failure")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    # Establish the non-overwrite evidence destination before running anything.
    with args.report.open("x") as output:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(NativeLoaderTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        report = {
            "schema": "hepta.ndu.loader.identity-controls.v1",
            "platform": platform.platform(), "python": sys.version,
            "tests_run": result.testsRun, "failures": len(result.failures),
            "errors": len(result.errors), "skips": len(result.skipped),
            "source_sha256": {
                name: hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest()
                for name in ("eprocess_native.py", "eprocess_reference.py",
                             "test_eprocess_native_loading.py")},
            "fixtures": FIXTURES, "cases": OBSERVATIONS,
            "scope": "Harmless loader identity and failure controls only; no HIA arithmetic qualification rerun",
            "status": "PASS" if result.wasSuccessful() else "FAIL"}
        output.write(json.dumps(report, indent=2) + "\n")
    raise SystemExit(0 if result.wasSuccessful() else 1)

