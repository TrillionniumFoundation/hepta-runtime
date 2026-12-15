"""HeptaCompute preparation entry point. No optimizer or model execution."""
import sys
sys.dont_write_bytecode = True
import argparse
import os
from pathlib import Path
import time
from common import (Ledger, Refusal, canonical, counters, file_manifest, fresh_dir, identity,
                    parse, pin_one_cpu, regular_bytes, resource_limits, sha, source_seal,
                    thread_env, wall_limit, write_json, write_raw)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--snapshot", type=Path, required=True)
    ap.add_argument("--parent", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--source-seal-sha256", required=True)
    ap.add_argument("--environment-binding", type=Path, required=True)
    ap.add_argument("--environment-binding-sha256", required=True)
    args = ap.parse_args()
    root = Path(__file__).absolute().parent
    sealed = source_seal(root, args.source_seal_sha256)
    protocol_raw = regular_bytes(root/"SOURCE_PROTOCOL.json", 128*1024)
    protocol = parse(protocol_raw)
    out_path = args.out.absolute()
    if out_path == root or root in out_path.parents or any(out_path == p.absolute() for p in (args.snapshot,args.parent)):
        raise Refusal("output overlaps frozen source/input")
    resource_limits(60, 1024*1024*1024)
    cpu = pin_one_cpu()
    os.environ.update(thread_env())
    out = fresh_dir(out_path)
    c = counters(); ledger = Ledger(out/"LEDGER.jsonl", c)
    start_cpu, start_wall = time.process_time(), time.monotonic()
    try:
        ledger.emit("prepare_started", source_seal_sha256=sealed)
        write_json(out/"STARTED.json", {"schema":"fair-margin-prepare-start-v1",
                   "source_seal_sha256":sealed,"protocol_sha256":sha(protocol_raw),"CPU":cpu})
        with wall_limit(90):
            environment_raw = regular_bytes(args.environment_binding.absolute(), 128*1024, args.environment_binding_sha256)
            from environment import capture
            environment = capture(parse(environment_raw))
            write_json(out/"ENVIRONMENT.json", environment)
            from input_snapshot import prepare
            c["original_input_reads_started"] = 1
            snapshot = regular_bytes(args.snapshot.absolute(), 2*1024*1024, protocol["input"]["snapshot_archive"]["sha256"])
            c["original_input_reads_completed"] = 1
            c["original_input_reads_started"] = 2
            parent = regular_bytes(args.parent.absolute(), 2*1024*1024, protocol["input"]["parent"]["gzip_sha256"])
            c["original_input_reads_completed"] = 2
            packet, parent_canonical, header, audit = prepare(
                snapshot, parent, protocol, sealed, sha(protocol_raw), c, ledger, start_cpu)
            identities = {
                "COMMON_PACKET.zip":write_raw(out/"COMMON_PACKET.zip", packet, 0o400),
                "PARENT_CANONICAL.json":write_raw(out/"PARENT_CANONICAL.json", parent_canonical, 0o400)
            }
            binding = {
                "schema":"fair-margin-input-binding-v1", "status":"INPUTS_BOUND_OPTIMIZERS_NOT_RUN",
                "source_seal_sha256":sealed, "protocol_sha256":sha(protocol_raw),
                "environment_binding_sha256":sha(environment_raw),
                "snapshot":identity(snapshot),"original_parent":identity(parent),
                "files":identities,"problem_identity":header["problem_identity"],"audit":audit,
                "counters":dict(c),"full_forward_or_value_quality_evaluated":False,
                "new_science_request_still_required":True
            }
            bound = write_json(out/"INPUT_BINDING.json", binding)
            ledger.emit("prepare_complete")
            ledger.close()
            receipt = {
                "schema":"fair-margin-prepare-receipt-v1","status":"INPUTS_BOUND_OPTIMIZERS_NOT_RUN",
                "input_binding":bound,"source_seal_sha256":sealed,"counters":dict(c),
                "CPU_seconds":time.process_time()-start_cpu,"wall_seconds":time.monotonic()-start_wall
            }
            rid = write_json(out/"PREPARATION_RECEIPT.json",receipt)
            mid = write_json(out/"MANIFEST.json", {"files":file_manifest(out)})
            write_json(out/"COMPLETE.json",{"status":receipt["status"],"input_binding":bound,
                       "receipt":rid,"manifest":mid})
            print(canonical({"status":receipt["status"],"input_binding":bound,
                             "packet":identities["COMMON_PACKET.zip"],"counters":c}).decode(), flush=True)
    except BaseException as error:
        try:
            ledger.emit("prepare_failed", exception=type(error).__name__)
        except Exception:
            pass
        ledger.close()
        write_json(out/"FAILURE.json",{"status":"FAILED_NO_RETRY","exception":type(error).__name__,
                   "message":str(error)[:600],"counters":dict(c),
                   "CPU_seconds":time.process_time()-start_cpu,"wall_seconds":time.monotonic()-start_wall})
        raise
    finally:
        ledger.close()

if __name__ == "__main__":
    main()
