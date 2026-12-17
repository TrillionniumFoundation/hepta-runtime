set -euo pipefail
binary="./target/release/hepta-runtime"
mkdir -p "$RUNNER_TEMP/rea-zip-evidence"
python3 - <<'PY'
import os, zipfile
from pathlib import Path
root = Path(os.environ["RUNNER_TEMP"]) / "rea-zip-evidence"
good = root / "apk-like-structural-only.zip"
with zipfile.ZipFile(good, "w", compression=zipfile.ZIP_STORED) as archive:
    archive.writestr("AndroidManifest.xml", b"not a real Android manifest")
    archive.writestr("classes.dex", b"not actual dex code")
    archive.writestr("resources.arsc", b"not actual resources")
    archive.writestr("META-INF/CERT.RSA", b"not a real certificate")
(root / "truncated.zip").write_bytes(good.read_bytes()[:-1])
with zipfile.ZipFile(root / "duplicate.zip", "w") as archive:
    archive.writestr("duplicate.txt", b"first")
    archive.writestr("duplicate.txt", b"second")
# Independent Python-written APK Signing Block *framing*, not a
# cryptographic signature. CRCs of ZIP members are authentic.
data = good.read_bytes()
end = len(data) - 22
directory = int.from_bytes(data[end + 16:end + 20], "little")
bogus_value = b"not-signed"
pair = (4 + len(bogus_value)).to_bytes(8, "little") + (0x7109871A).to_bytes(4, "little") + bogus_value
length = len(pair) + 24
block = length.to_bytes(8, "little") + pair + length.to_bytes(8, "little") + b"APK Sig Block 42"
wrapped = bytearray(data[:directory] + block + data[directory:])
shifted_end = end + len(block)
wrapped[shifted_end + 16:shifted_end + 20] = (directory + len(block)).to_bytes(4, "little")
(root / "fake-apk-signing-block.zip").write_bytes(wrapped)
with zipfile.ZipFile(root / "fake-apk-signing-block.zip") as archive:
    assert archive.testzip() is None and len(archive.namelist()) == 4
malformed = bytearray(wrapped)
new_directory = directory + len(block)
malformed[new_directory - 24:new_directory - 16] = (length + 1).to_bytes(8, "little")
(root / "bad-apk-signing-block.zip").write_bytes(malformed)
bad_crc = bytearray(data)
bad_crc[14] ^= 1  # local header CRC differs from central directory
(root / "bad-local-crc.zip").write_bytes(bad_crc)
PY
cat "$RUNNER_TEMP/rea-zip-evidence/apk-like-structural-only.zip" | "$binary" rea-worker --selected-path=/controlled/apk-like.zip > "$RUNNER_TEMP/rea-zip-evidence/observed.json"
python3 - "$RUNNER_TEMP/rea-zip-evidence/observed.json" <<'PY'
import json, sys
record = json.load(open(sys.argv[1]))
result = record["normalized_result"]
facts = result["header_facts"]
assert record["rea_evidence_compatible"] is False
assert record["coverage"]["status"] == "partial"
assert result["format"] == "zip"
assert facts["declared_entries"] == facts["checked_central_and_local_entries"] == 4
assert facts["apk_structure_hint_only"] is True
assert facts["legacy_signature_entry_count"] == 1
assert "signature" in " ".join(record["limitations"]).lower()
PY
cat "$RUNNER_TEMP/rea-zip-evidence/fake-apk-signing-block.zip" | "$binary" rea-worker --selected-path=/controlled/fake-signed.apk > "$RUNNER_TEMP/rea-zip-evidence/signing-block-structure.json"
python3 - "$RUNNER_TEMP/rea-zip-evidence/signing-block-structure.json" <<'PY'
import json, sys
record = json.load(open(sys.argv[1]))
facts = record["normalized_result"]["header_facts"]
assert record["rea_evidence_compatible"] is False
assert record["coverage"]["status"] == "partial"
assert facts["apk_signing_block_structure_present"] is True
assert facts["apk_signing_block_id_pairs"] == 1
assert facts["apk_v2_scheme_id_present"] is True
assert facts["apk_v3_scheme_id_present"] is False
assert "NOT cryptographic" in " ".join(record["limitations"])
PY
for invalid in truncated duplicate bad-apk-signing-block bad-local-crc; do
  if cat "$RUNNER_TEMP/rea-zip-evidence/$invalid.zip" | "$binary" rea-worker --selected-path=/controlled/bad.zip > "$RUNNER_TEMP/rea-zip-evidence/$invalid.out" 2> "$RUNNER_TEMP/rea-zip-evidence/$invalid.err"; then
    echo "ERROR: REA preview accepted invalid $invalid archive" >&2
    exit 1
  fi
  test ! -s "$RUNNER_TEMP/rea-zip-evidence/$invalid.out"
  test -s "$RUNNER_TEMP/rea-zip-evidence/$invalid.err"
done
