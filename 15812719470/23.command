python3 - <<'PY'
import hashlib, os, subprocess, sys
from pathlib import Path
binary = Path("target/release/hepta-runtime").resolve(strict=True)
with binary.open("rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
subprocess.run([
    sys.executable, "-u", "tests/rea_javascript_cancellation_external.py",
    "--runtime", str(binary), "--expected-runtime-sha256", digest,
    "--workspace", str(Path(os.environ["RUNNER_TEMP"]) / "rea-javascript-cancellation"),
    "--allow-owned-child-signals", "--allow-local-mcp",
], check=True)
PY
