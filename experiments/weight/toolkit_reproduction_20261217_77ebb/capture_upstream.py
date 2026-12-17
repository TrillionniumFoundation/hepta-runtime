"""Run unchanged upstream tests while preserving their temporary fixture directories.

Only cleanup is altered. Algorithms, assertions, process invocation, and runtime
guard are the exact pinned upstream sources. This retains the raw guard traces,
model/probe fixtures, shape manifests and generated patches for independent audit.
"""
from pathlib import Path
import runpy
import tempfile

root = Path(__file__).resolve().parent
fixture_root = root / "upstream_fixtures"
fixture_root.mkdir(exist_ok=True)
original = tempfile.TemporaryDirectory


class RetainedTemporaryDirectory(original):
    def __init__(self, *args, **kwargs):
        kwargs["dir"] = str(fixture_root)
        super().__init__(*args, **kwargs)

    def cleanup(self):
        self._finalizer.detach()


tempfile.TemporaryDirectory = RetainedTemporaryDirectory
runpy.run_path(str(root / "upstream/tests/test_wsp_toolkit_guard.py"), run_name="__main__")
