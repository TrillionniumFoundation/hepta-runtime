"""Independent data-only validation of the fixed derived artifact and all raw fragments."""
from pathlib import Path
import gzip
import hashlib
import io
import json
import os
import re
import signal
import stat
import time
import zipfile
import zlib

ROOT=Path("/tmp/runtime-bytes-fragment-actual-47396393044")
ZIP=ROOT/"original.zip"
EXPECTED={"bytes":13915355,"sha256":"0d7a6fb8f14fbe4778f30f167b8c80e42f6eab04719b2bd36aec73a4ddac2de7"}
PREFIX="fixed-bytes-success-readback/"
RECIPES=("runtime_bytes","text_budget","line_verify","editable_content","view_render","view_render_growth",
         "view_read","view_params","view_call","runtime_mcp","line_endpoint","delta","binary_codec",
         "policy","filesystem_public","text_editor_params")
def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
            "crc32":"%08x"%(zlib.crc32(raw)&0xffffffff)}
def same(actual,expected):
    assert all(actual[k]==v for k,v in expected.items()),(actual,expected)
def object_pairs(pairs):
    result={}
    for key,value in pairs:
        assert key not in result
        result[key]=value
    return result
def parse(raw):return json.loads(raw,object_pairs_hook=object_pairs)
def save(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    with (ROOT/name).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return pin(raw)
def main():
    start=time.monotonic_ns();deadline=start+60_000_000_000
    def check():assert time.monotonic_ns()<deadline
    def alarm(*_):raise TimeoutError("independent data-only 60 second wall")
    assert signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0)
    previous=signal.signal(signal.SIGALRM,alarm);signal.setitimer(signal.ITIMER_REAL,60)
    inventory=[];members={}
    try:
        before=ZIP.stat()
        with ZIP.open("rb") as stream:
            digest=hashlib.sha256();n=0
            while chunk:=stream.read(1<<20):check();digest.update(chunk);n+=len(chunk)
        assert {"bytes":n,"sha256":digest.hexdigest()}==EXPECTED
        with zipfile.ZipFile(ZIP) as archive:
            entries=archive.infolist()
            assert len(entries)==96 and len({e.filename for e in entries})==96
            assert sum(e.file_size for e in entries)<256<<20
            for e in entries:
                check()
                assert not e.is_dir() and not e.flag_bits&1
                assert stat.S_IFMT(e.external_attr>>16) in (0,stat.S_IFREG)
                assert e.filename and not e.filename.startswith("/") and "\\" not in e.filename
                assert all(p not in ("",".","..") for p in e.filename.split("/"))
                raw=archive.read(e)
                assert len(raw)==e.file_size and zlib.crc32(raw)&0xffffffff==e.CRC
                members[e.filename]=raw
                inventory.append({"name":e.filename,**pin(raw),"compressed_bytes":e.compress_size})
        report=parse(members[PREFIX+"report.json"])
        fragment_index=parse(members[PREFIX+"fragment-index.json"])
        old_inventory=parse(members[PREFIX+"complete-member-inventory.json"])
        same(pin(members[PREFIX+"fragment-index.json"]),report["fragment_index"])
        same(pin(members[PREFIX+"complete-member-inventory.json"]),report["inventory_report"])
        assert report["status"]=="COMPLETE_FIXED_BYTES_FRAGMENTED_READBACK"
        assert report["observer_wall_seconds"]==300 and report["cleanup_seconds"]==3
        assert report["elapsed_ns"]<300_000_000_000 and report["error"] is None
        assert report["new_run"]=="47396393044" and report["new_attempt"]=="1"
        assert report["complete_original_semantics_verified"] is True
        assert report["artifact_programs_executed"] is False and report["new_native_calls"]==0
        assert report["new_runtime_qualification"] is False and report["installed_qualification"] is False
        assert old_inventory["member_count"]==len(old_inventory["members"])==report["member_count"]==6713
        assert sum(e["bytes"] for e in old_inventory["members"])==report["logical_bytes"]==3236354638
        assert all(e["fully_streamed"] is True for e in old_inventory["members"])
        assert report["all_decoded_passes_bytes"]<=16<<30
        assert fragment_index["schema"]=="hepta.runtime.lossless-gzip-fragments.v2"
        assert fragment_index["raw_fragment_target_bytes"]==32<<20
        assert fragment_index["encoded_fragment_limit_bytes"]==64<<20
        assert fragment_index["base64_total_limit_bytes"]==128<<20
        assert fragment_index["all_decoded_passes_limit_bytes"]==16<<30
        rebuilt=ROOT/"reconstructed";rebuilt.mkdir(mode=0o700,exist_ok=False)
        decoded_rows=[];used=set();decoded=0;encoded_total=0;root_raw={}
        for ordinal,member in enumerate(fragment_index["members"]):
            whole_sha=hashlib.sha256();whole_git=hashlib.sha1(b"blob "+str(member["bytes"]).encode()+b"\0")
            whole_crc=0;offset=0
            target=rebuilt/("%06d.bin"%ordinal)
            fragments=member["fragments"]
            assert len(fragments)==max(1,(member["bytes"]+(32<<20)-1)//(32<<20))
            with target.open("xb") as output:
                for index,row in enumerate(fragments):
                    check()
                    assert row["index"]==index and row["raw_offset"]==offset
                    assert row["path"]=="%06d/%06d.gz"%(member["member_index"],index)
                    name=PREFIX+"selected/"+row["path"];assert name not in used;used.add(name)
                    compressed=members[name];same(pin(compressed),row["encoded"])
                    assert len(compressed)<=64<<20
                    encoded_total+=4*((len(compressed)+2)//3);assert encoded_total<=128<<20
                    decoder=zlib.decompressobj(31)
                    raw=decoder.decompress(compressed,(32<<20)+1)
                    assert len(raw)<=32<<20 and decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail
                    assert raw+decoder.flush()==raw
                    same(pin(raw),row["raw"])
                    assert len(raw)==min(32<<20,member["bytes"]-offset)
                    output.write(raw);whole_sha.update(raw);whole_git.update(raw);whole_crc=zlib.crc32(raw,whole_crc)
                    offset+=len(raw);decoded+=len(raw);assert decoded<=16<<30
                output.flush();os.fsync(output.fileno())
            actual={"bytes":offset,"sha256":whole_sha.hexdigest(),"git_blob":whole_git.hexdigest(),
                    "crc32":"%08x"%(whole_crc&0xffffffff)}
            same(actual,{k:member[k] for k in actual})
            decoded_rows.append({"name":member["name"],"local_path":str(target),**actual,"fragments":len(fragments)})
            if member["name"] in ("original-shard.json","original-shard-report.json"):
                root_raw[member["name"]]=target.read_bytes()
        assert len(decoded_rows)==fragment_index["member_count"]==report["selected_member_count"]==80
        assert len(used)==82
        metadata={PREFIX+n for n in ["report.json","fragment-index.json","complete-member-inventory.json",
             "original-run.json","original-run.json.stderr","original-jobs.json","original-jobs.json.stderr",
             "original-artifact.json","original-artifact.json.stderr","original-commit.json","original-commit.json.stderr",
             "original.zip.stderr"]}
        assert set(members)==used|metadata|{"fixed-bytes-reader-controls/stdout","fixed-bytes-reader-controls/stderr"}
        seal=parse(root_raw["original-shard.json"]); result=parse(root_raw["original-shard-report.json"])
        assert pin(root_raw["original-shard.json"])["sha256"]=="5e48d6e06ed2ac66379d3d8c89f3efb1dc06f67a9bdb3703167b40e60792ed67"
        assert pin(root_raw["original-shard-report.json"])["sha256"]=="10ac9655ab233d9246754ef265ee51765394f2fc069ebf0860f0f40c1467fbdb"
        assert seal["report_sha256"]==pin(root_raw["original-shard-report.json"])["sha256"]
        assert seal["binding"]==result["original_shard"]==report["original_binding"]
        assert seal["binding"]["recipes"]==list(RECIPES)
        assert seal["binding"]["invocation"]=="47239181793-1"
        assert seal["binding"]["native_sha256"]=="8874e133ecdfaa1fa6a49d6c64a0c8f21dc2cf37aba52df1261d039a5cbfb0c0"
        assert result["status"]=="ORIGINAL_SHARD_PASS" and result["phase"]=="original_shard_complete"
        assert result["rust_comparison_status"]=="PARTIAL"
        assert set(result["original_rust_comparisons"])==set(result["rust_recipe_processes"])==set(RECIPES)
        assert all(result["original_rust_comparisons"][k]["status"]=="PASS" for k in RECIPES)
        assert all(result[k] is False for k in ("production_activated","whole_runtime_replaced","old_stack_removal_qualified"))
        selected={"original-shard.json","original-shard-report.json"};checks=[]
        for name in sorted({n for v in result["rust_recipe_processes"].values() for n in v}):
            found=[r for r in result["checks"] if r.get("name")==name];assert len(found)==1
            row=found[0];assert row["exit_code"]==0 and row["timed_out"] is False and type(row["timeout_seconds"]) is int
            assert row["timeout_seconds"]>0;checks.append(row)
            for suffix in (".stdout",".stderr"):selected.add("data/"+name+suffix)
        selected|={"data/"+n for n in seal["files"] if n.startswith("original-continuation/") and n.endswith(".json")}
        assert selected=={r["name"] for r in decoded_rows}
        old_by_name={row["name"]:row for row in old_inventory["members"]}
        assert len(old_by_name)==6713 and set(old_by_name)=={"original-shard.json","original-shard-report.json"}|{"data/"+n for n in seal["files"]}
        for name,row in seal["files"].items():
            same(old_by_name["data/"+name],{k:row[k] for k in ("bytes","sha256")})
        for row in decoded_rows:
            same(old_by_name[row["name"]],{k:row[k] for k in ("bytes","sha256","git_blob","crc32")})
        joblog=(ROOT/"original-job.log").read_text()
        lines=[line[line.index("{"):] for line in joblog.splitlines() if '"final_retention":' in line]
        assert len(lines)==1;terminal=parse(lines[0])
        assert terminal["status"]==report["status"] and terminal["elapsed_ns"]<300_000_000_000
        assert terminal["native_or_installed_qualification"] is False
        same(pin(members[PREFIX+"report.json"]),terminal["report"])
        final=terminal["final_retention"];assert len(final["metadata"])==12
        for row in final["metadata"]:
            same(pin(members[PREFIX+row["name"]]),{k:v for k,v in row.items() if k!="name"})
        assert encoded_total==report["retained_fragment_base64_bytes"]
        total=encoded_total+sum(4*((len(members[n])+2)//3) for n in metadata)
        assert total==final["all_actual_retained_base64_bytes"]<=128<<20
        assert final["final_complete_fragment_readback"]["files"]==82
        assert final["final_complete_fragment_readback"]["independent_complete_leaf_sha_and_exact_namespace"] is True
        api_names=["original-run.json","original-jobs.json","original-artifact.json","original-commit.json","original.zip"]
        assert len(report["commands"])==5
        for name,row in zip(api_names,report["commands"]):
            assert row["returncode"]==0 and row["reaped"] is True
            if name!="original.zip":same(pin(members[PREFIX+name]),row["stdout"])
            same(pin(members[PREFIX+name+".stderr"]),row["stderr"])
        control=members["fixed-bytes-reader-controls/stderr"].decode()
        actual_ids=re.findall(r"^(test_[a-z0-9_]+) .* \.\.\. ok$",control,re.M)
        assert len(actual_ids)==len(set(actual_ids))==25 and re.search(r"\nRan 25 tests in [0-9.]+s\n\nOK\n\Z",control)
        assert members["fixed-bytes-reader-controls/stdout"]==b""
        original_job=report["original_job_terminal"];assert original_job["whole_job_seconds"]==1671 and original_job["whole_job_budget_seconds"]==2700
        assert original_job["job"]==145138295484 and original_job["conclusion"]=="success"
        assert original_job["parent_run_conclusion"]=="failure" and original_job["parent_failure_preserved"] is True
        assert ZIP.stat()==before
        save("derived-zip-member-inventory.json",inventory)
        save("complete-reconstructed-members.json",decoded_rows)
        save("original-process-checks.json",checks)
        save("actual-original-reader-report.json",report)
        save("actual-original-reader-terminal.json",terminal)
        value={"schema":"hepta.runtime.fixed-bytes-fragments-independent-data-readback.v3","status":"PASS",
            "derived_artifact_id":15873476894,"derived_zip":EXPECTED,"derived_complete_members":96,
            "derived_logical_bytes":sum(r["bytes"] for r in inventory),
            "selected_complete_original_members":80,"selected_complete_raw_bytes":decoded,
            "independent_frames":82,"all_selected_whole_pins_checked":True,
            "original_full_inventory_members":6713,"original_full_inventory_logical_bytes":3236354638,
            "original_full_inventory_scope":"Physical full reads by fixed CI reader; independent source-bound seal/inventory comparison here",
            "actual_fixed_reader_elapsed_ns_before_final":report["elapsed_ns"],
            "actual_fixed_reader_terminal_elapsed_ns":terminal["elapsed_ns"],
            "actual_fixed_reader_budget_seconds":300,"actual_fixed_reader_cleanup_seconds":3,
            "actual_retained_encoded_bytes":total,"actual_all_decoded_passes_bytes":report["all_decoded_passes_bytes"],
            "original_whole_job_seconds":1671,"original_whole_job_budget_seconds":2700,
            "original_process_checks":len(checks),"original_all_16_recipe_statuses":report["original_recipe_statuses"],
            "original_native_invocation":"47239181793-1","historical_compiler":report["historical_compiler"],
            "frozen_runtime":report["frozen_runtime"],"old_failed_batch_run_preserved":True,
            "new_native_execution":False,"new_installed_or_R9_qualification":False,
            "independent_budget_seconds":60,"independent_elapsed_ns":time.monotonic_ns()-start,
            "reconstruction_directory":str(rebuilt),"original_report_file":next(r["local_path"] for r in decoded_rows if r["name"]=="original-shard-report.json")}
        saved=save("independent-readback.json",value)
        check();print(json.dumps({"status":"PASS","report":saved,"elapsed_ns":time.monotonic_ns()-start}),flush=True);check()
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)
if __name__=="__main__":main()
