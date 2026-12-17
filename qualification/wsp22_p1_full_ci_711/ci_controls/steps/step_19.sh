python3 - <<'PYCODE'
import hashlib, os, subprocess, sys
from pathlib import Path
binary = Path("target/release/hepta-runtime").resolve(strict=True)
with binary.open("rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
source = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
subprocess.run([
    sys.executable, "-I", "-B", "tests/check_mcp_diagnostic_backpressure.py",
    "--binary", str(binary), "--expected-binary-sha256", digest,
    "--expected-source", source,
    "--output", str(Path(os.environ["RUNNER_TEMP"]) / "mcp-diagnostic-backpressure"),
], check=True)
PYCODE
