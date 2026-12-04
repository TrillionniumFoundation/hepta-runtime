"""Read complete original Actions ZIP bytes; never execute an artifact program."""
import base64, gzip, hashlib, json, os, pathlib, stat, struct, subprocess, time, zipfile, zlib

REPO = "TrillionniumFoundation/hepta-runtime"
HEAD = "855cae987c8d8938091a353a11d08e9dd827341f"
ITEMS = [{"label":"transport-15801400960","run":47250918343,"job":144766332532,"artifact":15801400960,"bytes":1000528,"sha256":"6187a10f0bcf0bd50da7cf611d53f30fef1fc87936fc21d1434a0261a870c61c","conclusion":"success","original_name":"hia-r8-original-transport-shard-storage-47250918343-1"},{"label":"transport-15801435766","run":47250918343,"job":144766332641,"artifact":15801435766,"bytes":9248,"sha256":"137ad4f68b5137084ae18a44dc888df3a3ed7bbc9e7aeec9868ae4dc32258777","conclusion":"success","original_name":"hia-r8-original-transport-shard-json-47250918343-1"},{"label":"transport-15801780759","run":47250918343,"job":144766334406,"artifact":15801780759,"bytes":5780,"sha256":"b1a3306e38a450e5a3d8258c4560c74ddb416a72c5d5a84961ac4c48449a558c","conclusion":"success","original_name":"hia-r8-original-transport-toolchain-47250918343-1"},{"label":"transport-15801800899","run":47250918343,"job":144766332550,"artifact":15801800899,"bytes":52342,"sha256":"a099a231a70f8a9202eda7c6442843984a62b76a9a053fb64e57a05b0b6dcff5","conclusion":"success","original_name":"hia-r8-original-transport-shard-text-47250918343-1"},{"label":"transport-15802030692","run":47250918343,"job":144766334660,"artifact":15802030692,"bytes":9396,"sha256":"b979662c4316e0bd3521435f6ab6912fb042b68a876433f80e66d1e0a7f63991","conclusion":"success","original_name":"hia-r8-original-transport-shard-view_components-47250918343-1"},{"label":"transport-15802090202","run":47250918343,"job":144766332539,"artifact":15802090202,"bytes":5371,"sha256":"40098033da712c606c10b96ea72ed9cfa85c189495d5378dea27dfdfa3bb7220","conclusion":"success","original_name":"hia-r8-original-transport-prepared-source-47250918343-1"},{"label":"transport-15802370347","run":47250918343,"job":144766332581,"artifact":15802370347,"bytes":472103,"sha256":"22a24b64e52931dfb3158db584d5dff60d109670e148da865260336aef0e4588","conclusion":"success","original_name":"hia-r8-original-transport-build-47250918343-1"},{"label":"transport-15802445190","run":47250918343,"job":144766332590,"artifact":15802445190,"bytes":134794,"sha256":"b6406979c29d892a39a4057664d369a3c3eece472c906e9d75e6d6f660a5d99f","conclusion":"success","original_name":"hia-r8-original-transport-shard-batch_effects-47250918343-1"},{"label":"transport-15802520498","run":47250918343,"job":144766332669,"artifact":15802520498,"bytes":237971,"sha256":"c016baffc7d90b8a32b4d2ac36669b949bde47d1bc3e2fa7d8d06470393eb349","conclusion":"success","original_name":"hia-r8-original-transport-shard-system-47250918343-1"},{"label":"transport-15802760520","run":47250918343,"job":144766332596,"artifact":15802760520,"bytes":99807,"sha256":"75fde6a7e555ed6914da956531a8ace7073d9dec312992883264f8466edcf185","conclusion":"success","original_name":"hia-r8-original-transport-shard-config-47250918343-1"},{"label":"transport-15802761017","run":47250918343,"job":144766334587,"artifact":15802761017,"bytes":6626,"sha256":"65b028720b04168f0f70074c8db29998c0e94a465fb8175c55de830a5946514d","conclusion":"success","original_name":"hia-r8-original-transport-source-47250918343-1"},{"label":"transport-15802855473","run":47250918343,"job":144766332753,"artifact":15802855473,"bytes":13028,"sha256":"71acc16bd2069891bf08e9a99ef2fd184b1e0f24600083f9a047f66adee30a75","conclusion":"success","original_name":"hia-r8-original-transport-shard-execution-47250918343-1"},{"label":"transport-15803000640","run":47250918343,"job":144766334319,"artifact":15803000640,"bytes":920835,"sha256":"a32e69bdd4c1a1ba1c8feefe722e6b871d2bccf0d992291004ea95d631ef4f43","conclusion":"success","original_name":"hia-r8-original-transport-shard-view-47250918343-1"},{"label":"transport-15803080022","run":47250918343,"job":144766104097,"artifact":15803080022,"bytes":1048,"sha256":"046ea7056fe37e7e8046df6814c7885a732f4a2de0e86226aa781abe2cd82535","conclusion":"success","original_name":"hia-r8-continuation-transport-controls-47250918343-1"},{"label":"transport-15803110052","run":47250918343,"job":144766332661,"artifact":15803110052,"bytes":5520,"sha256":"68d02ec5420f45e4a7ce09081478ef77779e788ee4af6c026d5f06a2214e2939","conclusion":"success","original_name":"hia-r8-original-transport-owner-system-47250918343-1"},{"label":"transport-15803180017","run":47250918343,"job":144766332525,"artifact":15803180017,"bytes":5513,"sha256":"9a6c1b1c35b8b4e2911723974c8cf171e7a336904d84257e0f76073d758e4ff5","conclusion":"success","original_name":"hia-r8-original-transport-owner-view-47250918343-1"},{"label":"transport-15803317419","run":47250918343,"job":144775706920,"artifact":15803317419,"bytes":10495,"sha256":"78241b4e59a21acb75485278c6a11a21232c4d2aac172724cdb60e5fda6de0dd","conclusion":"failure","original_name":"hia-r8-continuation-summary-47250918343-1"},{"label":"transport-15803350043","run":47250918343,"job":144766332611,"artifact":15803350043,"bytes":7253,"sha256":"26db65b30468bb12ee2d78cb63bb5ba60e6754deea5f9bc014e1763c1fb45bde","conclusion":"success","original_name":"hia-r8-original-transport-shard-batch_planning-47250918343-1"},{"label":"transport-15803390300","run":47250918343,"job":144766332591,"artifact":15803390300,"bytes":700327,"sha256":"17077b0a37357d7a4f9f82ca6bff852b1777a31f50a7b61ae47d4867cd15103d","conclusion":"success","original_name":"hia-r8-original-transport-shard-shell-47250918343-1"}]
OUT = pathlib.Path(os.environ["RUNNER_TEMP"]) / "hia-r8-continuation-transport-originals"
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
