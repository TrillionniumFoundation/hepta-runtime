"""Private input/code preparation only: existing three checkpoints, no numerical imports."""
from pathlib import Path
import argparse,base64,gzip,hashlib,io,json,os,re,traceback,zipfile
from common import need,save,write,sha,verify_sources,syncdir
import candidates as candidate_module
HERE=Path(__file__).resolve().parent
TEMPLATE_SHA="05e488f9fee09281dd29579da33ee5fc2b6c1f48a5cd3d791d3c1a09ff047be6"
TEMPLATE_BYTES=158467
ARCHIVE_SHA="0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2"
ARCHIVE_BYTES=1188391

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--research",type=Path,required=True)
    ap.add_argument("--four-arm-archive",type=Path,required=True)
    ap.add_argument("--template",type=Path,required=True)
    ap.add_argument("--publication-commit",required=True)
    ap.add_argument("--output",type=Path,required=True)
    args=ap.parse_args()
    os.umask(0o077)
    need(re.fullmatch(r"[0-9a-f]{40}",args.publication_commit) is not None,"published full commit")
    verify_sources(HERE)
    template=args.template.read_bytes()
    need(len(template)==TEMPLATE_BYTES and sha(template)==TEMPLATE_SHA,"frozen private-free cloud template")
    fixed=json.loads((HERE/"CANDIDATES_PRESEED.json").read_text())
    archive=args.four_arm_archive.read_bytes()
    need(len(archive)==ARCHIVE_BYTES and sha(archive)==ARCHIVE_SHA,"original four-arm whole archive")
    selected={}
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        for arm in ("B35","Q26_B35"):
            data=z.read("private/"+arm+"_CHECKPOINT.json.gz")
            expected=fixed["identities"][arm]
            need(len(data)==expected["original_gzip_bytes"] and sha(data)==expected["original_gzip_sha256"],"existing candidate gzip "+arm)
            raw=gzip.decompress(data);need(len(raw)<=1048576,"bounded existing model JSON")
            model=json.loads(raw)
            need(candidate_module.identity(model)==expected["canonical_sha256"],"existing full model canonical "+arm)
            selected[arm]=model
    q=candidate_module.head(selected["Q26_B35"])[:3]
    b=candidate_module.head(selected["B35"])[3]
    private={"schema":"wsp-fit53-fixed-private-head-words-v1","Q26_Q_hex":[x.hex() for row in q for x in row],
             "B35_B_hex":[x.hex() for x in b]}
    private_bytes=(candidate_module.canonical(private)+"\n").encode()
    need(len(private_bytes)<=32768,"exact196 private word payload size")
    args.output.mkdir(parents=True,exist_ok=False);syncdir(args.output.parent);syncdir(args.output)
    try:
        write(args.output/"private_heads.json",private_bytes)
        _,receipt=candidate_module.load(args.research,args.output/"private_heads.json",fixed)
        text=template.decode()
        mark='PRIVATE_WORDS_BASE64="__PRIVATE_HEAD_WORDS_BASE64__"'
        pub='PUBLICATION_COMMIT="__PUBLICATION_COMMIT__"'
        need(text.count(mark)==1 and text.count(pub)==1,"exact two literal materialization sites")
        text=text.replace(mark,'PRIVATE_WORDS_BASE64="'+base64.b64encode(private_bytes).decode()+'"')
        text=text.replace(pub,'PUBLICATION_COMMIT="'+args.publication_commit+'"')
        entry=text.encode();need(len(entry)<=262144,"existing Colab code-file size bound")
        write(args.output/"additional_frozen32_private.py",entry)
        report={"schema":"fit53-additional-validation-private-preparation-v1",
            "status":"PRIVATE_ENTRY_PREPARED_SCIENCE_NOT_STARTED",
            "publication_commit":args.publication_commit,"public_template":{"bytes":len(template),"sha256":sha(template)},
            "private_code_file":{"path":str(args.output/"additional_frozen32_private.py"),"bytes":len(entry),"sha256":sha(entry)},
            "private_head_payload":{"bytes":len(private_bytes),"sha256":sha(private_bytes),"words":196},
            "whole_original_four_arm_archive":{"bytes":len(archive),"sha256":sha(archive)},
            "complete_candidates":receipt,"existing_source_checkpoint_decodes":3,
            "canonical_model_roundtrips":4,"source_research":str(args.research),
            "numerical_imports":0,"new_schedule_generation":0,"model_calls":0,"DP_calls":0,"solver_calls":0,
            "private_code_and_words_must_remain_in_owned_account":True,"public_git_contains_private_words":False}
        save(args.output/"PREPARE_RECEIPT.json",report)
        print(json.dumps({"status":report["status"],"private_code_file":report["private_code_file"],
                          "private_head_payload_sha256":sha(private_bytes)}),flush=True)
    except BaseException as exc:
        save(args.output/"PREPARE_FAILURE.json",{"status":"FAILED_PRIVATE_PREPARATION_NO_SCIENCE",
            "error_type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc(),
            "model_calls":0,"DP_calls":0,"solver_calls":0,"new_schedules":0})
        raise
if __name__=="__main__":main()
