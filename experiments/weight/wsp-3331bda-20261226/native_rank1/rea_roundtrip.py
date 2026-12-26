"""Independent storage integration check. No neural inference is performed."""
from pathlib import Path
import argparse,base64,json,tempfile
from rpc import LocalRPC
from model import check,digest,view,bits,block,ROOT


def read(rpc,name,raw):
    path=rpc.input/(name+".safetensors")
    with path.open("xb") as stream:
        stream.write(view(raw))

    def query(tool,params):
        y=rpc.request("tools/call",dict(name=tool,arguments=dict(path=str(path),**params)))
        check(y.get("isError") is not True,"REA error")
        rpc.log.append(tool)
        return json.loads(y["content"][0]["text"])

    description=query("rea_inspect_model",dict(hash="full",collection="tensors"))
    info=description["source"]
    check(info["full_sha256"]==digest(view(raw)) and description["tensor_count"]==1,"identity")
    result=query("rea_read_model",dict(expected_version=info["observed_version"],
                 expected_header_sha256=info["header_sha256"],expected_full_sha256=info["full_sha256"],
                 tensor_name="readout",offset=0,length=1152))["result"]
    body=bytes.fromhex(result["bytes_hex"])
    check(digest(body)==result["sha256"] and body==raw,"REA body mismatch")
    return body


def main():
    parser=argparse.ArgumentParser()
    for name in ("runtime","input","bodies"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    receipt=json.loads((ROOT/"native.json").read_bytes())
    check(digest(args.input.read_bytes())==receipt["calibration_sha256"],"fixture digest")
    f=json.loads(args.input.read_bytes())
    payload=json.loads(args.bodies.read_bytes())
    summary={}
    with tempfile.TemporaryDirectory(prefix="e6-rea-") as tmp:
        with LocalRPC(args.runtime.resolve(strict=True),Path(tmp)) as rpc:
            parent=read(rpc,"damaged",block([bits(w) for w in f["damaged"]]))
            for label in ("correct","wrong"):
                outcome=receipt["outcomes"][label]
                proposal=base64.b64decode(payload[label],validate=True)
                check(digest(view(proposal))==outcome["candidate_sha256"],"candidate binding")
                staged=rpc.stage(parent,proposal)
                try:
                    value=read(rpc,label,staged)
                finally:
                    undone=rpc.restore(parent)
                after=read(rpc,label+"_restored",undone)
                check(after==parent and value==proposal,"transaction mismatch")
                summary[label]=dict(restored=True,source_sha256=digest(view(parent)),
                       candidate_sha256=digest(view(value)),restored_sha256=digest(view(after)),
                       decision_from_saved_test=outcome["reject_mask"])
    print(json.dumps(dict(source_sha256=digest(Path(__file__).read_bytes()),tools=rpc.log,
          records=summary,readback_bytes_per_tensor=1152,additional_native_hia_calls=0,
          new_forward_passes=0,production_adopted=False),indent=2,sort_keys=True))


if __name__=="__main__":
    main()
