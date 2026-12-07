"""A cached fixed point cannot authorize an independently substituted compiler."""
from __future__ import annotations

from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "hia_native_build_cache_subject",
    Path(__file__).resolve().parents[1] / "scripts/hia_native_build.py")
subject = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(subject)

PINNED_GENERATION = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"


class NativeCompilerCacheTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-compiler-cache-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = b"independent non-executable compiler-source fixture\n"
        compiler_source = self.root / "compiler/examples/hia_bootstrap/selfhost.hepta"
        compiler_source.parent.mkdir(parents=True)
        compiler_source.write_bytes(self.source)
        # Exercise only bootstrap admission. The real constructor's full Git
        # source verification is an earlier, independent boundary; no compiler
        # image in these adversarial tests is ever mapped or executed.
        self.builder = object.__new__(subject.NativeBuild)
        self.builder.hepta = self.root / "compiler"
        self.builder.root = self.root / "build"
        self.builder.root.mkdir()
        self.builder.identity = {
            "commit": subject.HEPTA_COMMIT,
            "tree": subject.HEPTA_TREE,
            "files": {"examples/hia_bootstrap/selfhost.hepta": sha256(self.source).hexdigest()},
        }
        self.builder.compiler = None
        self.builder.compiler_sha256 = None

    def cache(self, image, expected=None):
        folder = self.builder.root / "bootstrap"
        folder.mkdir()
        for label in ("B1", "B2", "B3"):
            (folder / (label + ".image.bin")).write_bytes(image)
        receipt = {
            "schema": "hepta.runtime.native-bootstrap.v1",
            "dependency": self.builder.identity,
            "compiler_source_sha256": sha256(self.source).hexdigest(),
            "generation_sha256": sha256(image).hexdigest() if expected is None else expected,
            "qualification": "development_fixed_point",
            "matching_source_cold_qualified": False,
        }
        (folder / "bootstrap.json").write_text(json.dumps(receipt))
        return folder

    def test_consistently_rehashed_three_generations_and_receipt_cannot_select_compiler(self):
        self.cache(b"substituted compiler bytes; deliberately never executable")
        with self.assertRaisesRegex(ValueError, "pinned compiler generation"):
            self.builder.bootstrap()
        self.assertIsNone(self.builder.compiler)
        self.assertIsNone(self.builder.compiler_sha256)

    def test_substitution_fails_before_any_generation_is_read_or_executed(self):
        folder = self.cache(b"substituted compiler bytes")
        for label in ("B1", "B2", "B3"):
            (folder / (label + ".image.bin")).unlink()
        with self.assertRaisesRegex(ValueError, "pinned compiler generation"):
            self.builder.bootstrap()

    def test_claiming_the_pinned_digest_does_not_admit_changed_image_bytes(self):
        self.cache(b"changed bytes under an unchanged pinned digest", PINNED_GENERATION)
        with self.assertRaisesRegex(ValueError, "cached compiler generation changed"):
            self.builder.bootstrap()
        self.assertIsNone(self.builder.compiler)

    def test_fresh_equal_generations_do_not_publish_a_different_compiler(self):
        helper = ModuleType("tools.qualify_hia_selfhost")
        generations = []

        def build_seed(folder):
            seed = folder / "B0.so"
            seed.write_bytes(b"non-executable seed fixture")
            return seed, {"seed_only": True}

        def compile_stage(folder, label, previous, source, **options):
            self.assertEqual(source, self.source)
            image = folder / (label + ".image.bin")
            image.write_bytes(b"equal but independently substituted compiler generations")
            generations.append(label)
            return image, {"produced_sha256": sha256(image.read_bytes()).hexdigest()}

        helper.build_seed = build_seed
        helper.compile_stage = compile_stage
        with patch.dict(sys.modules, {"tools.qualify_hia_selfhost": helper}), \
                patch.object(self.builder, "_recheck"):
            with self.assertRaisesRegex(ValueError, "pinned compiler generation"):
                self.builder.bootstrap()
        self.assertEqual(generations, ["B1", "B2", "B3"])
        self.assertFalse((self.builder.root / "bootstrap/bootstrap.json").exists())
        self.assertIsNone(self.builder.compiler)

    def test_changed_admitted_image_is_rejected_on_subsequent_use(self):
        image = self.root / "previously-admitted.image"
        image.write_bytes(b"first bytes")
        self.builder.compiler = image
        self.builder.compiler_sha256 = sha256(image.read_bytes()).hexdigest()
        image.write_bytes(b"later bytes")
        with self.assertRaisesRegex(ValueError, "admitted native compiler image changed"):
            self.builder.bootstrap()


if __name__ == "__main__":
    unittest.main()
