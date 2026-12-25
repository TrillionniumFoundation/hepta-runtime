"""Verbatim fixed-62649 identity helpers; no compiler import."""
from hashlib import sha256
from pathlib import Path

PINNED_Z3_VERSION = "4.15.4"


class SafeCoreRejected(ValueError):
    def __init__(self, message, *, counterexample=None, validation=None):
        super().__init__("E_HIA_SAFE_CORE: " + message)
        self.counterexample = counterexample
        self.validation = validation


def require(condition, message):
    if not condition:
        raise SafeCoreRejected(message)


def _solver_identity(z):
    require(z.get_version_string() == PINNED_Z3_VERSION, "the pinned Z3 version is required")
    function = z.z3core.Z3_get_version.__defaults__[0].f
    libraries = [item for item in function._objects.values() if hasattr(item, "_name")]
    require(len(libraries) == 1, "ambiguous loaded solver library")
    library = Path(libraries[0]._name).resolve(strict=True)
    require(library.stat().st_size <= 128 * 1024 * 1024, "solver library size is outside the identity budget")
    digest = sha256()
    for path in sorted(Path(z.__file__).parent.glob("*.py")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return {"name": "Z3", "version": z.get_version_string(), "binding_sha256": digest.hexdigest(),
            "library_sha256": sha256(library.read_bytes()).hexdigest()}
