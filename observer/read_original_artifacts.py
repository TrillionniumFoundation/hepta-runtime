"""Read complete original Actions ZIP bytes; never execute an artifact program."""
import base64, gzip, hashlib, json, os, pathlib, stat, struct, subprocess, time, zipfile, zlib

REPO = "TrillionniumFoundation/hepta-runtime"
HEAD = "6f91f697f1025281f428267b1a871d46bc71fdec"
ITEMS = [{"label":"r8-current-system-owner","run":47239181793,"job":144732116931,"artifact":15792101506,"bytes":6002,"sha256":"52570bdd0e61c056cd07603528f7ad9087ddc0af0cc6b0e068658665493633fc","conclusion":"cancelled"},{"label":"r8-current-execution-shard","run":47239181793,"job":144732116973,"artifact":15792020718,"bytes":16170384,"sha256":"320e5fea5c8ff96800f6cb9e09bc2e05fb7c147957aef55dc461aafd68ee2a08","conclusion":"cancelled"},{"label":"r8-current-system-shard","run":47239181793,"job":144732116931,"artifact":15792346432,"bytes":81783987,"sha256":"71d96b0071a6ae6c9d435893324248904857d24e37da64a0806647f9d94c5672","conclusion":"cancelled"}]
OUT = pathlib.Path(os.environ["RUNNER_TEMP"]) / "hia-r8-current-completed-partitions-readback"
OUT.mkdir(mode=0o700, exist_ok=False)
START = time.monotonic_ns()

def pin(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}

def api(path):
    raw = subprocess.check_output(["gh","api","repos/"+REPO+"/"+path], timeout=120)
    return raw, json.loads(raw)

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True)+"\n")

def keep(name, size, small):
    if small:
        return True
    parts = pathlib.PurePosixPath(name).parts
    if "source" in parts or "sources" in parts or "src" in parts or "site-packages" in parts:
        return False
    base = parts[-1]
    return size <= 32*1024*1024 and (
        base.endswith((".json", ".receipt", ".log", ".trace", ".stdout", ".stderr"))
        or base in ("stdout.bin","stderr.bin","owner.bin","master.bin","output.bin")
    )

all_cases = []
capsules = {}
for item in ITEMS:
    directory = OUT/item["label"]
    directory.mkdir()
    metadata = {}
    for key, endpoint in [
        ("run","actions/runs/"+str(item["run"])),
        ("job","actions/jobs/"+str(item["job"])),
        ("artifact","actions/artifacts/"+str(item["artifact"]))
    ]:
        raw, value = api(endpoint)
        (directory/(key+".json")).write_bytes(raw)
        metadata[key] = value
    assert metadata["run"]["id"] == item["run"] and metadata["run"]["head_sha"] == HEAD
    assert metadata["job"]["id"] == item["job"] and metadata["job"]["run_id"] == item["run"]
    assert metadata["job"]["status"] == "completed" and metadata["job"]["conclusion"] == item["conclusion"]
    artifact = metadata["artifact"]
    assert artifact["id"] == item["artifact"] and artifact["size_in_bytes"] == item["bytes"]
    assert artifact["workflow_run"]["id"] == item["run"] and artifact["workflow_run"]["head_sha"] == HEAD
    assert not artifact["expired"] and artifact["digest"] == "sha256:"+item["sha256"]
    archive = directory/"original.zip"
    with archive.open("xb") as stream:
        subprocess.run(["gh","api","repos/"+REPO+"/actions/artifacts/"+str(item["artifact"])+"/zip"],
                       stdout=stream, check=True, timeout=300)
    h = hashlib.sha256()
    with archive.open("rb") as stream:
        while chunk := stream.read(1024*1024):
            h.update(chunk)
    assert archive.stat().st_size == item["bytes"] and h.hexdigest() == item["sha256"]
    inventory, selected, raw_members, summaries = [], [], {}, []
    total = 0
    selected_total = 0
    members_started = time.monotonic_ns()
    with zipfile.ZipFile(archive) as z:
        names = [entry.filename for entry in z.infolist()]
        assert len(names) == len(set(names)), "duplicate ZIP member name"
        assert sum(entry.file_size for entry in z.infolist()) <= 8*1024**3
        for entry in z.infolist():
            name = entry.filename
            parts = pathlib.PurePosixPath(name).parts
            assert name and not name.startswith("/") and ".." not in parts and "\\" not in name
            save = not entry.is_dir() and keep(name, entry.file_size, item["bytes"] < 1024*1024)
            chunks = [] if save else None
            digest, crc, size = hashlib.sha256(), 0, 0
            with z.open(entry) as stream:
                while data := stream.read(1024*1024):
                    digest.update(data)
                    crc = zlib.crc32(data, crc)
                    size += len(data)
                    if chunks is not None:
                        chunks.append(data)
            assert size == entry.file_size and (crc & 0xffffffff) == entry.CRC
            row = {"name":name,"bytes":size,"sha256":digest.hexdigest(),"crc32":"%08x"%(crc & 0xffffffff),
                   "compressed_bytes":entry.compress_size,"external_attr":entry.external_attr,
                   "directory":entry.is_dir(),"selected_complete_bytes":save}
            inventory.append(row)
            total += size
            if save:
                data = b"".join(chunks)
                selected_total += len(data)
                assert selected_total <= 128*1024*1024, "selected original data budget exceeded"
                target = "member-%05d.bin" % len(selected)
                (directory/target).write_bytes(data)
                selected.append(dict(row, retained_file=target))
                raw_members[name] = {"pin":pin(data),"base64":base64.b64encode(data).decode()}
                if name.endswith(".json"):
                    try:
                        obj = json.loads(data)
                    except (ValueError, UnicodeError):
                        obj = None
                    if isinstance(obj, dict):
                        fields = {}
                        for key in (
                            "schema","passed","status","returncode","exit_code","timed_out","timeout_seconds",
                            "qualification_wall_limit_seconds","cleanup_wall_limit_seconds","nested_wall_elapsed_ns",
                            "cleanup_wall_elapsed_ns","wall_elapsed_ns","native_nested_ns","native_cleanup_ns",
                            "native_qualification_limit_seconds","native_cleanup_limit_seconds","source_head",
                            "source_count","stage_count","node_count","total_nodes","original_limit_seconds",
                            "cleanup_limit_seconds","scope","whole_cold_qualified","whole_native_delivery_qualified"
                        ):
                            if key in obj and isinstance(obj[key], (str,int,float,bool,type(None))):
                                fields[key] = obj[key]
                        if fields:
                            summaries.append({"name":name,"pin":pin(data),"fields":fields})
    case = {"original":item,"head":HEAD,"zip":pin(archive.read_bytes()) if item["bytes"] < 1024*1024
            else {"bytes":item["bytes"],"sha256":h.hexdigest()},
            "members":len(inventory),"decoded_bytes":total,
            "all_members_complete_crc_and_sha256":True,
            "members_read_elapsed_ns":time.monotonic_ns()-members_started,
            "selected_complete_members":len(selected),"selected_complete_bytes":selected_total,
            "native_gate_qualified_by_this_reader":False}
    write_json(directory/"inventory.json", inventory)
    write_json(directory/"selected.json", selected)
    write_json(directory/"outcome-fields.json", summaries)
    write_json(directory/"report.json", case)
    capsule = {"schema":"hepta.original-actions-complete-readback.v1",
               "report":case,"inventory":inventory,"selected":selected,
               "original_metadata":metadata,"original_complete_selected_members":raw_members}
    encoded = json.dumps(capsule,sort_keys=True,separators=(",",":")).encode()
    compressed = gzip.compress(encoded,mtime=0)
    assert len(compressed) <= 12*1024*1024, "complete readback capsule exceeds declared retention"
    (directory/"complete-capsule.json.gz").write_bytes(compressed)
    capsules[item["label"]] = {"decoded":pin(encoded),"gzip":pin(compressed)}
    print("HEPTA_ORIGINAL_READBACK_REPORT "+json.dumps(case,sort_keys=True),flush=True)
    for offset in range(0,len(compressed),24576):
        print("HEPTA_ORIGINAL_READBACK_CHUNK "+json.dumps(
            {"label":item["label"],"offset":offset,
             "base64":base64.b64encode(compressed[offset:offset+24576]).decode()},sort_keys=True),flush=True)
    # The original official artifact remains authoritative; avoid duplicating its large ZIP.
    archive.unlink()
    all_cases.append(case)
report = {"schema":"hepta.r8.original-readback-observer.v1","passed":True,"source_head":HEAD,
          "cases":all_cases,"capsules":capsules,"elapsed_ns":time.monotonic_ns()-START,
          "artifact_code_executed":False,"original_native_budgets_changed":False,
          "native_gate_qualified_by_this_reader":False}
write_json(OUT/"report.json", report)
print("HEPTA_ORIGINAL_READBACK_COMPLETE "+json.dumps(report,sort_keys=True),flush=True)
