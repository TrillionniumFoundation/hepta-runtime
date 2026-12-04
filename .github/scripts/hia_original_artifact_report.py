"""Read an immutable original Actions ZIP and export bounded original reports.

The entire compressed archive is streamed once into a temporary file and checked
against its caller-pinned byte count and SHA-256 before any member is exported.
No artifact code, native job or original request is executed by this reader.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile


CHUNK_BYTES = 1024 * 1024
MEMBER_BYTES = 16 * 1024 * 1024
TOTAL_SELECTED_BYTES = 128 * 1024 * 1024
MAX_SELECTED_MEMBERS = 128
ROOT_REPORT = "hia-current-rust-native/report.json"
# Exact names independently observed in the original artifact's verified index.
# Copy bytes only; never print or execute the retained control stdin payloads.
ORIGINAL_CONTROL_MEMBERS = frozenset({
    "hia-current-rust-native/native/acceptance/native-control-1.stdout",
    "hia-current-rust-native/native/acceptance/native-control-2.command.json",
    "hia-current-rust-native/native/acceptance/native-control-1.stdin",
    "hia-current-rust-native/native/acceptance/native-control-2.stdin",
})

# This profile reads one existing failed installed campaign, never a new job.
# Names are derived from the exact producer sources, not asserted present.
INSTALLED_9E_ROOT_REPORT = 'hia-current-campaign/report.json'
INSTALLED_9E_IDENTITY = {'repository': 'TrillionniumFoundation/hepta-runtime', 'artifact': 15895166655, 'expected_run': 47412421234, 'expected_head': '9e13ee817116668ecc5b6118bee7813ee188e78b', 'expected_size': 2999195051, 'expected_sha256': '8b1e20ce06be984d339b195f48d88cc006138e64f2bdebf2aa36b3e32d78a09e'}
INSTALLED_9E_MEMBERS = frozenset({
    'hia-current-campaign/acceptance.command.json',
    'hia-current-campaign/acceptance.stderr',
    'hia-current-campaign/acceptance.stdout',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/artifact-gate/pip-install.json',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/artifact-gate/pip-install.stderr',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/artifact-gate/pip-install.stdout',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/artifact-gate/result.json',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/ordinary-native-install.exec.trace',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/ordinary-native-install.json',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/ordinary-native-install.stderr',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/ordinary-native-install.stdout',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/work-0/release/build.json',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/work-0/release/distribution.json',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/work-0/release/source-bootstrap/process-owner.receipt',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/work-0/release/toolchain/process-owner.receipt',
    'hia-current-campaign/acceptance/default-distribution/explicit-false/work-0/release/wheel/build.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/artifact-gate/pip-install.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/artifact-gate/pip-install.stderr',
    'hia-current-campaign/acceptance/default-distribution/omitted/artifact-gate/pip-install.stdout',
    'hia-current-campaign/acceptance/default-distribution/omitted/artifact-gate/result.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/ordinary-native-install.exec.trace',
    'hia-current-campaign/acceptance/default-distribution/omitted/ordinary-native-install.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/ordinary-native-install.stderr',
    'hia-current-campaign/acceptance/default-distribution/omitted/ordinary-native-install.stdout',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/build.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/cold/final-cold.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/cold/master.receipt',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/cold/process-owner.receipt',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/distribution.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/cold.native-cold/toolchain/process-owner.receipt',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/release/build.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/release/distribution.json',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/release/source-bootstrap/process-owner.receipt',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/release/toolchain/process-owner.receipt',
    'hia-current-campaign/acceptance/default-distribution/omitted/work-0/release/wheel/build.json',
    'hia-current-campaign/acceptance/default-distribution/result.json',
    'hia-current-campaign/acceptance/native-control-1.command.json',
    'hia-current-campaign/acceptance/native-control-1.stderr',
    'hia-current-campaign/acceptance/native-control-1.stdout',
    'hia-current-campaign/acceptance/native-control-2.command.json',
    'hia-current-campaign/acceptance/native-control-2.stderr',
    'hia-current-campaign/acceptance/native-control-2.stdout',
    'hia-current-campaign/acceptance/native-owner-controls.command.json',
    'hia-current-campaign/acceptance/native-owner-controls.stderr',
    'hia-current-campaign/acceptance/native-owner-controls.stdout',
    'hia-current-campaign/acceptance/native-owner-controls/qualification.json',
    'hia-current-campaign/acceptance/native-worker-install.command.json',
    'hia-current-campaign/acceptance/native-worker-install.stderr',
    'hia-current-campaign/acceptance/native-worker-install.stdout',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/diagnostics.json',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/journal.command.json',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/journal.stderr',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/journal.stdout',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/unit.command.json',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/unit.stderr',
    'hia-current-campaign/acceptance/owner-diagnostics-1a24314b209-17b2b-1/unit.stdout',
    'hia-current-campaign/acceptance/public-default-and-false.command.json',
    'hia-current-campaign/acceptance/public-default-and-false.stderr',
    'hia-current-campaign/acceptance/public-default-and-false.stdout',
    'hia-current-campaign/acceptance/report.json',
    'hia-current-campaign/lifecycle.command.json',
    'hia-current-campaign/lifecycle.stderr',
    'hia-current-campaign/lifecycle.stdout',
    'hia-current-campaign/lifecycle/report.json',
    'hia-current-campaign/report.json',
})


# One completed historical native invocation; this is not current installed qualification.
# Names follow the exact original archive producer. Optional absence remains explicit.
FINAL_7AE_ROOT_REPORT = 'manifest.json'
FINAL_7AE_IDENTITY = {'repository': 'TrillionniumFoundation/hepta-runtime', 'artifact': 15899730620, 'expected_run': 47426050106, 'expected_head': '7ae9cb7ff5e653318040bdfb627b1533877fd775', 'expected_size': 4060869580, 'expected_sha256': '329bd7cbf70913086dc7cba1685468c1e5a2ddd66d14ad89ed9e2aae36029e46'}
FINAL_7AE_REQUIRED = frozenset(['manifest.json', 'diagnostics.json', 'tar.process.json', 'diagnostics/result.json'])
FINAL_7AE_MEMBERS = frozenset({
    'archive-owner.process.json',
    'archive-owner.stderr',
    'archive-owner.stdout',
    'diagnostics.json',
    'diagnostics/compiler-cold.json',
    'diagnostics/native-build.json',
    'diagnostics/original-native-report.json',
    'diagnostics/original-native.json',
    'diagnostics/prepared-report.json',
    'diagnostics/regex-evidence-controls.json',
    'diagnostics/result.json',
    'initial.json',
    'manifest.json',
    'tar.process.json',
})


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    def constant(_value):
        raise ValueError("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def copy_verified(source, destination, expected_size, expected_sha256):
    require(type(expected_size) is int and expected_size > 0, "invalid archive byte bound")
    require(re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is not None, "invalid archive SHA-256")
    digest, count = hashlib.sha256(), 0
    while part := source.read(min(CHUNK_BYTES, expected_size - count + 1)):
        count += len(part)
        require(count <= expected_size, "original archive exceeds pinned byte count")
        digest.update(part)
        destination.write(part)
    require(count == expected_size, "original archive is truncated")
    require(digest.hexdigest() == expected_sha256, "original archive SHA-256 differs")
    destination.flush()
    destination.seek(0)
    return {"bytes": count, "sha256": digest.hexdigest()}


def verify_metadata(raw, args):
    value = strict_json(raw)
    require(value.get("id") == args.artifact and value.get("expired") is False,
            "original artifact identity or expiration differs")
    require(value.get("workflow_run", {}).get("id") == args.expected_run
            and value["workflow_run"].get("head_sha") == args.expected_head,
            "original artifact run or source head differs")
    require(value.get("size_in_bytes") == args.expected_size
            and value.get("digest") == "sha256:" + args.expected_sha256,
            "original artifact byte or digest metadata differs")
    return value


def require_installed_9e_identity(args):
    require(all(getattr(args, name) == value for name, value in INSTALLED_9E_IDENTITY.items()),
            "installed-9e reader must bind the one fixed original artifact")


def require_final_7ae_identity(args):
    require(all(getattr(args, name) == value for name, value in FINAL_7AE_IDENTITY.items()),
            'final-7ae reader must bind the one fixed original artifact')


def report_members(archive, *, installed_9e=False, final_7ae=False):
    require(not (installed_9e and final_7ae), 'original selection profiles are mutually exclusive')
    members = archive.infolist()
    require(len(members) <= 100000, "archive directory exceeds reader bound")
    names = [row.filename for row in members]
    require(len(names) == len(set(names)), "duplicate ZIP member")
    index = []
    for row in members:
        name = row.filename
        require(len(name) <= 4096 and not name.startswith(("/", "\\"))
                and "\\" not in name and all(part not in ("", ".", "..")
                for part in name.rstrip("/").split("/")), "unsafe ZIP member name")
        mode = row.external_attr >> 16
        require(not stat.S_ISLNK(mode), "ZIP symlink is not admissible")
        index.append({"name": name, "bytes": row.file_size,
                      "compressed_bytes": row.compress_size, "zip_crc32": f"{row.CRC:08x}"})
    root_report = (FINAL_7AE_ROOT_REPORT if final_7ae
                   else INSTALLED_9E_ROOT_REPORT if installed_9e else ROOT_REPORT)
    require(root_report in names, "original outer report is absent")
    if final_7ae:
        require(FINAL_7AE_REQUIRED <= set(names), 'final-7ae required original reports are absent')
        chosen = [row for row in members if not row.is_dir() and row.filename in FINAL_7AE_MEMBERS]
    elif installed_9e:
        chosen = [row for row in members if not row.is_dir() and row.filename in INSTALLED_9E_MEMBERS]
    else:
        basenames = {"report.json", "result.json", "manifest.json", "final-cold.json",
                     "distribution.json", "process-owner.receipt", "download-pins.json"}
        chosen = [row for row in members if not row.is_dir()
                  and row.filename.startswith(("hia-current-rust-native/", "hia-rust-release-input/"))
                  and "/private/" not in row.filename and "/source/" not in row.filename
                  and "/source-export/" not in row.filename and "/source-rebuild/" not in row.filename
                  and (row.filename.rsplit("/", 1)[-1] in basenames
                       or row.filename in ORIGINAL_CONTROL_MEMBERS)]
    require(len(chosen) <= MAX_SELECTED_MEMBERS, "selected report count exceeds reader bound")
    require(all(row.file_size <= MEMBER_BYTES and row.compress_size <= MEMBER_BYTES for row in chosen),
            "selected original report exceeds member byte bound")
    require(sum(row.file_size for row in chosen) <= TOTAL_SELECTED_BYTES,
            "selected original reports exceed aggregate byte bound")
    return index, chosen


def export_reports(source, output, *, installed_9e=False, final_7ae=False):
    with zipfile.ZipFile(source) as archive:
        index, chosen = report_members(archive, installed_9e=installed_9e, final_7ae=final_7ae)
        (output / "central-directory.json").write_bytes(encoded(index))
        selected = output / "selected"
        selected.mkdir(mode=0o700)
        records = []
        for position, info in enumerate(chosen):
            target = selected / (f"{position:03d}-" + info.filename.rsplit("/", 1)[-1])
            count, digest = 0, hashlib.sha256()
            with archive.open(info) as original, target.open("xb") as result:
                while part := original.read(65536):
                    count += len(part)
                    require(count <= MEMBER_BYTES, "selected original member grew")
                    digest.update(part)
                    result.write(part)
            # Reading to EOF also validates the original member's ZIP CRC.
            require(count == info.file_size, "selected original member length differs")
            records.append({"original_name": info.filename, "output": str(target.relative_to(output)),
                            "bytes": count, "sha256": digest.hexdigest(),
                            "zip_crc32": f"{info.CRC:08x}"})
        return records


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, newurl):
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    for name in ("artifact", "expected-run", "expected-size"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--installed-9e", action="store_true",
                        help="read only the fixed original 9e installed-campaign artifact")
    parser.add_argument('--final-7ae', action='store_true',
                        help='read only the fixed completed original 7ae aggregate artifact')
    args = parser.parse_args(argv)
    require(not (args.installed_9e and args.final_7ae), 'original selection profiles are mutually exclusive')
    require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository) is not None,
            "invalid repository")
    require(re.fullmatch(r"[0-9a-f]{40}", args.expected_head) is not None, "invalid source head")
    require(0 < args.expected_size <= 8 * 1024**3, "archive exceeds explicit eight-GiB reader bound")
    if args.installed_9e:
        require_installed_9e_identity(args)
    if args.final_7ae:
        require_final_7ae_identity(args)
    token = os.environ.get("GITHUB_TOKEN")
    require(bool(token), "Actions read token is required")
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    report = {"schema": "hepta.original-artifact-report-readback.v1", "status": "READ_FAILED",
              "repository": args.repository, "artifact_id": args.artifact,
              "run_id": args.expected_run, "source_head": args.expected_head,
              "whole_zip_digest_verified": False, "native_calls": 0,
              "original_requests_replayed": 0, "business_result_reclassified": False}
    endpoint = f"https://api.github.com/repos/{args.repository}/actions/artifacts/{args.artifact}"
    opener = urllib.request.build_opener(NoRedirect())
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "hia-original-report-reader"}

    def metadata():
        with opener.open(urllib.request.Request(endpoint, headers=headers), timeout=30) as response:
            require(response.status == 200, "artifact metadata status differs")
            raw = response.read(1024 * 1024 + 1)
        require(len(raw) <= 1024 * 1024, "artifact metadata exceeds bound")
        verify_metadata(raw, args)
        return raw

    try:
        original_metadata = metadata()
        (output / "artifact-metadata.json").write_bytes(original_metadata)
        try:
            response = opener.open(urllib.request.Request(endpoint + "/zip", headers=headers), timeout=30)
        except urllib.error.HTTPError as redirect:
            require(redirect.code in (301, 302, 303, 307, 308), "artifact redirect was refused")
            location = redirect.headers.get("Location", "")
        else:
            response.close()
            raise ValueError("expected signed artifact redirect")
        parsed = urllib.parse.urlsplit(location)
        require(parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password,
                "invalid artifact blob location")
        temporary_root = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
        require(shutil.disk_usage(temporary_root).free >= args.expected_size + 256 * 1024**2,
                "insufficient scratch space for the pinned original archive")
        # TemporaryFile is never part of the uploaded directory and is removed
        # on success or refusal. The GitHub token is not forwarded to this URL.
        with tempfile.TemporaryFile(dir=temporary_root) as archive:
            with urllib.request.urlopen(location, timeout=60) as original:
                require(original.status == 200, "original archive HTTP status differs")
                if original.headers.get("Content-Length") is not None:
                    require(int(original.headers["Content-Length"]) == args.expected_size,
                            "original archive HTTP byte count differs")
                report["archive"] = copy_verified(original, archive, args.expected_size, args.expected_sha256)
            report["whole_zip_digest_verified"] = True
            report["selected_members"] = export_reports(
                archive, output, installed_9e=args.installed_9e, final_7ae=args.final_7ae)
            if args.final_7ae:
                selected_names = {row['original_name'] for row in report['selected_members']}
                report['selection_profile'] = 'fixed-original-final-7ae'
                report['allowlisted_members'] = sorted(FINAL_7AE_MEMBERS)
                report['absent_allowlisted_members'] = sorted(FINAL_7AE_MEMBERS - selected_names)
                report['zip_crc_scope'] = 'selected_original_members_read_to_eof'
                report['nested_tar_payloads_read_or_extracted'] = False
                report['business_semantics_reexecuted'] = False
            if args.installed_9e:
                selected_names = {row["original_name"] for row in report["selected_members"]}
                report["selection_profile"] = "fixed-original-installed-9e"
                report["allowlisted_members"] = sorted(INSTALLED_9E_MEMBERS)
                report["absent_allowlisted_members"] = sorted(INSTALLED_9E_MEMBERS - selected_names)
                report["zip_crc_scope"] = "selected_original_members_read_to_eof"
        after_metadata = metadata()
        (output / "artifact-metadata-after.json").write_bytes(after_metadata)
        report["metadata_before_sha256"] = hashlib.sha256(original_metadata).hexdigest()
        report["metadata_after_sha256"] = hashlib.sha256(after_metadata).hexdigest()
        report["status"] = "READ_COMPLETE"
    except Exception as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)[:1000]}
        raise
    finally:
        (output / "readback.json").write_bytes(encoded(report))
        print(json.dumps({key: report[key] for key in ("status", "artifact_id", "whole_zip_digest_verified",
                                                     "native_calls", "original_requests_replayed")}))


if __name__ == "__main__":
    main()
