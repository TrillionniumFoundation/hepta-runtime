"""Admit one fixed, fully read Cargo archive transport into a fresh private cache.

This helper performs no network access, Cargo command, compiler, or native work.
The caller retains its original shared 600-second deadline, held-FD reader and
create-only private publisher. Original offline/configuration gates remain due.
"""
from pathlib import Path
import hashlib
import io
import json
import math
import re
import stat
import tomllib
import zipfile

INDEX_PIN = {"bytes": 130133, "sha256": "609829357cb755d1fb3f9db4e0e98ebdb6e3371d97974ab31b1a7c4d4d58ef99"}
RUNTIME_COMMIT = "24ddfd69abe1e7376a5790c1946f90f78ff4e549"
RUNTIME_TREE = "2f5544efbba685878c01031ba7224161bbee4e62"
LOCK_BLOB = "b66ea794c5880070025755926241382fe2486989"
LOCK_PIN = {"bytes": 90202, "sha256": "b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823"}
MAX_CRATE = 64 << 20
MAX_TAR = 130 << 20


def _need(value, message):
    if not value:
        raise ValueError(message)


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "duplicate transport JSON field")
            result[key] = value
        return result
    def bad_constant(value):
        raise ValueError("non-finite transport JSON constant")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)


def _tick(remaining):
    value = remaining()
    _need(type(value) in (int, float) and math.isfinite(value) and value > 0,
          "original cache deadline expired")
    return value


def _read(config, path, expected, maximum, remaining):
    _tick(remaining)
    path = Path(path)
    _need(path.is_absolute() and ".." not in path.parts, "absolute transport path required")
    pin, raw = config.read_or_snapshot(path, maximum)
    _need(type(raw) is bytes and pin["link_count"] == 1 and 0 < len(raw) <= maximum,
          "complete ordinary single-link transport input required")
    actual = _pin(raw)
    _need(actual == {key: pin[key] for key in ("bytes", "sha256")}
          and actual == expected, "complete transport input pin differs")
    _tick(remaining)
    return pin, raw


def _packages(lock):
    rows = []
    for row in lock["package"]:
        origin = row.get("source")
        if origin is None:
            continue
        _need(origin == "registry+https://github.com/rust-lang/crates.io-index",
              "locked dependency origin differs")
        name, version, checksum = row["name"], row["version"], row["checksum"]
        _need(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-]+", name)
              and type(version) is str and re.fullmatch(r"[0-9A-Za-z.+-]+", version)
              and type(checksum) is str and re.fullmatch(r"[0-9a-f]{64}", checksum),
              "locked dependency fields differ")
        rows.append({"name": name, "version": version, "checksum": checksum})
    _need(len(rows) == 360 and len({(r["name"], r["version"]) for r in rows}) == 360,
          "exact original 360 locked dependencies required")
    return rows


def _field(header, start, width):
    value = header[start:start + width]
    end = value.find(b"\0")
    if end >= 0:
        _need(not any(value[end:]), "nonzero bytes after USTAR field terminator")
        value = value[:end]
    return value.decode("ascii", "strict")


def _octal(header, start, width):
    value = header[start:start + width].rstrip(b"\0 ").lstrip(b" ")
    _need(re.fullmatch(rb"[0-7]+", value) is not None, "ordinary USTAR octal required")
    return int(value, 8)


def _tar_members(raw, packages, remaining):
    """Validate every header, member, padding byte and exact original order."""
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_TAR and len(raw) % 10240 == 0,
          "bounded complete ordinary USTAR required")
    names = [p["name"] + "-" + p["version"] + ".crate" for p in packages]
    _need(len(names) == len(set(names)), "duplicate locked archive filename")
    position, total, rows = 0, 0, []
    for package, name in zip(packages, names):
        _tick(remaining)
        _need(position + 512 <= len(raw), "missing USTAR header")
        header = raw[position:position + 512]
        _need(any(header), "premature USTAR terminator")
        _need(sum(header[:148]) + 8 * 32 + sum(header[156:]) == _octal(header, 148, 8),
              "USTAR header checksum differs")
        _need(header[257:263] == b"ustar\0" and header[263:265] == b"00"
              and header[156:157] in (b"\0", b"0"), "ordinary USTAR format/type required")
        _need(_field(header, 0, 100) == name and not _field(header, 345, 155)
              and not _field(header, 157, 100) and not _field(header, 265, 32)
              and not _field(header, 297, 32), "USTAR member path/link/owner differs")
        _need(_octal(header, 100, 8) == 0o400 and _octal(header, 108, 8) == 0
              and _octal(header, 116, 8) == 0 and _octal(header, 136, 12) == 0,
              "USTAR mode/uid/gid/time differs")
        size = _octal(header, 124, 12)
        start = position + 512
        end = start + size
        padded = start + ((size + 511) // 512) * 512
        _need(0 < size <= MAX_CRATE and padded <= len(raw), "USTAR member bounds differ")
        digest = hashlib.sha256(memoryview(raw)[start:end]).hexdigest()
        _need(digest == package["checksum"] and not any(raw[end:padded]),
              "whole locked crate bytes or member padding differ")
        rows.append({"path": name, "offset": start, "bytes": size,
                     "sha256": digest, "mode": 0o400})
        total += size
        _need(total <= 128 << 20, "complete crate transport is too large")
        position = padded
    _need(len(raw) - position >= 1024 and not any(raw[position:]),
          "USTAR trailing member, truncation or nonzero suffix")
    _tick(remaining)
    return rows, total


def _metadata(raw, index, packages, rows, total, remaining):
    expected = index["metadata_members"]
    _need(type(expected) is list and len(expected) == 21
          and len({r["path"] for r in expected}) == 21, "exact metadata inventory required")
    bodies = {}
    with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
        infos = archive.infolist()
        _need([i.filename for i in infos] == [r["path"] for r in expected],
              "complete metadata ZIP order or inventory differs")
        for info, row in zip(infos, expected):
            _tick(remaining)
            _need(not info.is_dir() and "/" not in info.filename and "\\" not in info.filename
                  and info.flag_bits & 1 == 0 and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                  and info.external_attr >> 16 == 0o600
                  and 0 <= info.file_size <= 8 << 20 and info.file_size == row["bytes"],
                  "metadata member type/mode/bounds differ")
            body = archive.read(info)
            _need(_pin(body) == {key: row[key] for key in ("bytes", "sha256")},
                  "complete metadata CRC/bytes/SHA differ")
            bodies[info.filename] = body
    lock = bodies["Cargo.lock"]
    _need(_pin(lock) == LOCK_PIN
          and hashlib.sha1(b"blob " + str(len(lock)).encode() + b"\0" + lock).hexdigest() == LOCK_BLOB,
          "actual original Cargo.lock bytes differ")
    _need(_packages(tomllib.loads(lock.decode("utf-8", "strict"))) == packages
          and _json(bodies["packages.json"]) == packages, "metadata actual locked rows differ")
    _need(_pin(bodies["downloader.py"]) == {k: index["downloader"][k] for k in ("bytes", "sha256")}
          and _pin(bodies["observer.py"]) == {k: index["observer_source"][k] for k in ("bytes", "sha256")},
          "original downloader/observer whole source differs")
    prior = _json(bodies["download-report.json"])
    terminal = _json(bodies["download-terminal.json"])
    _need(prior["schema"] == "hia.R5.locked-cargo-transport.v1" and prior["mode"] == "download"
          and prior["status"] == "LOCKED_OFFICIAL_ARCHIVES_TRANSPORT_READY" and prior["passed"] is True
          and prior["runtime_commit"] == RUNTIME_COMMIT and prior["runtime_tree"] == RUNTIME_TREE
          and prior["packages"] == packages and prior["work_seconds"] == 450
          and prior["cleanup_seconds"] == 3 and 0 <= prior["elapsed_seconds"] < 450
          and prior["cargo_executed"] is False and prior["native_executed"] is False
          and prior["offline_fetch_executed"] is False and prior["configuration_qualified"] is False,
          "actual transport report is not a complete original-domain success")
    _need(terminal["schema"] == "hia.R5.locked-cargo-download-terminal.v1"
          and terminal["passed"] is True and terminal["packages"] == 360
          and 0 <= terminal["elapsed_seconds"] < 450
          and terminal["report"] == index["download_report"]
          and _pin(bodies["download-report.json"]) == {k: index["download_report"][k] for k in ("bytes", "sha256")}
          and _pin(bodies["download-terminal.json"]) == {k: index["download_terminal"][k] for k in ("bytes", "sha256")},
          "original transport terminal or full report identity differs")
    actual_rows = {r["path"]: {k: r[k] for k in ("bytes", "sha256", "mode")} for r in rows}
    _need(actual_rows == index["crate_rows"] == prior["archive_members"]
          and total == index["crate_bytes"] == prior["crate_total_bytes"]
          and prior["archive"] == terminal["archive"]
          and {k: prior["archive"][k] for k in ("bytes", "sha256")} == index["items"]["locked-crates.tar"],
          "actual whole crate inventory differs from original report")
    commands = []
    _need(len(prior["commands"]) == 5, "original transport command count differs")
    for ordinal in range(5):
        name = "command-%02d" % ordinal
        command = _json(bodies[name + ".json"])
        _need(command == prior["commands"][ordinal] and command["status"] == "PASS"
              and command["exit_code"] == 0 and command["leader_reaped"] is True
              and command["owned_group_absent"] is True and command["cleanup_complete"] is True
              and command["automatic_retry"] is False and command["killed"] is False
              and 0 <= command["cleanup_seconds"] <= 3
              and 0 <= command["elapsed_seconds"] < command["seconds"],
              "original transport child/cleanup did not complete")
        for suffix in ("stdout", "stderr"):
            _need(_pin(bodies[name + "." + suffix]) == {k: command[suffix][k] for k in ("bytes", "sha256")},
                  "original complete command stream differs")
        commands.append({"ordinal": ordinal, "elapsed_seconds": command["elapsed_seconds"],
                         "cleanup_seconds": command["cleanup_seconds"]})
    commit = bodies["command-01.stdout"]
    _need(hashlib.sha1(b"commit " + str(len(commit)).encode() + b"\0" + commit).hexdigest() == RUNTIME_COMMIT,
          "original normal-checkout commit bytes differ")
    completed = [_json(line) for line in bodies["command-04.stdout"].splitlines()]
    _need(len(completed) == 361 and completed[-1] == {
        "status": "ALL_LOCKED_ARCHIVES_COMPLETE", "count": 360, "bytes": total},
        "original official downloader terminal differs")
    seen = set()
    for row in completed[:-1]:
        name = row["name"] + "-" + row["version"] + ".crate"
        _need(name in actual_rows and name not in seen and row["status"] == "LOCKED_ARCHIVE_COMPLETE"
              and row["bytes"] == actual_rows[name]["bytes"]
              and row["checksum"] == row["sha256"] == actual_rows[name]["sha256"]
              and row["url"] == "https://static.crates.io/crates/" + row["name"] + "/" + name,
              "original official archive result differs")
        seen.add(name)
    _need(len(seen) == 360, "original official archives incomplete")
    _tick(remaining)
    return {"members": len(bodies), "original_commands": commands,
            "original_download_seconds": terminal["elapsed_seconds"],
            "normal_original_Cargo_lock_and_commit": True}


def admit_transported_crates(config, packages, cache, missing, report, *,
                             index_path, tar_path, metadata_path, expected_index_pin,
                             remaining, private_write):
    state = {"schema": "hia.R5.fixed-official-crates-admission.v1", "status": "HOLD",
             "cargo_or_native_executed": False, "configuration_qualified": False,
             "published": [], "existing": []}
    report["transported_archives"] = state
    _tick(remaining)
    _need(expected_index_pin == INDEX_PIN, "receiver selected another transport index")
    cache = Path(cache)
    _need(cache.is_absolute() and ".." not in cache.parts, "absolute fresh private cache required")
    index_pin, index_raw = _read(config, index_path, INDEX_PIN, 1 << 20, remaining)
    index = _json(index_raw)
    _need(index["schema"] == "hia.R5.locked-official-crates-Git-custody.v1"
          and index["runtime_commit"] == RUNTIME_COMMIT and index["runtime_tree"] == RUNTIME_TREE
          and index["cargo_lock_git_blob"] == LOCK_BLOB and index["packages"] == packages
          and index["crate_count"] == len(packages) == 360
          and index["download_work_budget_seconds"] == 450 and index["publication_work_budget_seconds"] == 300
          and index["cleanup_seconds"] == 3 and index["all_chunks_created_and_fresh_fully_read_back"] is True
          and index["normal_R5_lock_source_before_after_unchanged"] is True
          and index["cargo_or_native_executed"] is False
          and index["offline_index_or_configuration_qualified"] is False
          and set(index["items"]) == {"locked-crates.tar", "metadata.zip"},
          "fixed transport scope or original locked package sequence differs")
    _need(type(packages) is list and all(type(r) is dict and set(r) == {"name", "version", "checksum"}
                                       for r in packages), "exact original package rows required")
    missing_names = [p["name"] + "-" + p["version"] + ".crate" for p in missing]
    _need(len(set(missing_names)) == len(missing_names)
          and all(p in packages for p in missing), "original caller missing set differs")
    tar_pin, tar_raw = _read(config, tar_path, index["items"]["locked-crates.tar"], MAX_TAR, remaining)
    metadata_pin, metadata_raw = _read(config, metadata_path, index["items"]["metadata.zip"], 8 << 20, remaining)
    rows, total = _tar_members(tar_raw, packages, remaining)
    metadata = _metadata(metadata_raw, index, packages, rows, total, remaining)
    state["inputs_before"] = {"index": index_pin, "tar": tar_pin, "metadata": metadata_pin}
    state["metadata"] = metadata
    state["complete_tar"] = {"members": len(rows), "member_bytes": total, **_pin(tar_raw)}
    actual_missing = []
    for row in rows:
        _tick(remaining)
        path = cache / row["path"]
        try:
            pin, raw = config.read_or_snapshot(path, MAX_CRATE)
        except FileNotFoundError:
            actual_missing.append(row)
            continue
        expected = {k: row[k] for k in ("bytes", "sha256")}
        _need(_pin(raw) == expected and {k: pin[k] for k in ("bytes", "sha256")} == expected
              and pin["mode"] == 0o400 and pin["link_count"] == 1,
              "existing private archive differs from complete locked bytes")
        state["existing"].append({"path": row["path"], **pin})
    _need([r["path"] for r in actual_missing] == missing_names,
          "actual private missing set differs from original fill_private_cache")
    for row in actual_missing:
        _tick(remaining)
        body = tar_raw[row["offset"]:row["offset"] + row["bytes"]]
        private_write(cache / row["path"], body, 0o400)
        state["published"].append({"path": row["path"], "bytes": len(body), "sha256": row["sha256"]})
        _tick(remaining)
    final_rows = []
    for row in rows:
        _tick(remaining)
        pin, raw = config.read_or_snapshot(cache / row["path"], MAX_CRATE)
        expected = {k: row[k] for k in ("bytes", "sha256")}
        _need(_pin(raw) == expected and {k: pin[k] for k in ("bytes", "sha256")} == expected
              and pin["mode"] == 0o400 and pin["link_count"] == 1,
              "published private archive differs from locked bytes or mode")
        final_rows.append({"path": row["path"], **pin})
    after = {}
    for name, path, expected, maximum, before in (
        ("index", index_path, INDEX_PIN, 1 << 20, index_pin),
        ("tar", tar_path, index["items"]["locked-crates.tar"], MAX_TAR, tar_pin),
        ("metadata", metadata_path, index["items"]["metadata.zip"], 8 << 20, metadata_pin)):
        pin, raw = _read(config, path, expected, maximum, remaining)
        _need(pin == before, "original transport input changed after private publication")
        after[name] = pin
    state["inputs_after"] = after
    state["complete_private_archive_rows"] = final_rows
    _tick(remaining)
    state["status"] = "FIXED_TRANSPORT_ADMITTED_NOT_CONFIGURED"
    return []
