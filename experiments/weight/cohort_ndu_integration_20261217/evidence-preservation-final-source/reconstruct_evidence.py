"""Recover exact original members and final source contents from saved evidence.

The original full compressed archive and one nested compressed source archive
are not reconstructed or claimed byte-identical. No binary is executed.
"""
from pathlib import Path, PurePosixPath
import argparse
import datetime
import hashlib
import json
import tarfile
import zipfile


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(x):
    return (json.dumps(x,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode()


def main():
    p=argparse.ArgumentParser();p.add_argument("--root",required=True,type=Path)
    p.add_argument("--fixtures",required=True,type=Path);p.add_argument("--output",required=True,type=Path)
    a=p.parse_args();a.output.mkdir(exist_ok=False)
    index={};input_pins={}
    def add(raw,origin):index.setdefault((len(raw),digest(raw)),(raw,origin))
    sources=[("verified_subset",a.root/"native-preservation-v4/Hepta_Cohort_Verified_Native_Members_20261217.zip",
              "a813f4b154b457a2f91be84a84512d808ac57f2f6a55aaaea9af86432f495790"),
             ("source_proposal",a.root/"final-v4/Hepta_Cohort_Campaign_Source_Proposal_20261217.zip",
              "783bccdb21648fad0484defb641b5a516bbae9539b463e9c55517e691235370a")]
    for label,path,expected in sources:
        raw=path.read_bytes();assert digest(raw)==expected
        input_pins[label]={"bytes":len(raw),"sha256":expected}
        with zipfile.ZipFile(path) as z:
            if label=="verified_subset":
                original_manifest_raw=z.read("ORIGINAL_EVIDENCE_MANIFEST_V4.json")
                final_closure_raw=z.read("verified-members/FINAL_SOURCE_CLOSURE.json")
                manifest=json.loads(original_manifest_raw)
                closure=json.loads(final_closure_raw)
            for name in z.namelist():add(z.read(name),label+":"+name)
    path=a.root/"runtime-cohort-inputs.tar.gz";raw=path.read_bytes()
    assert digest(raw)=="4b0255816fa1a37091dd1c7d5bbac057cea4c0cf0f92b1506f7de0080493a536"
    input_pins["original_inputs"]={"bytes":len(raw),"sha256":digest(raw)}
    add(raw,"local_original_inputs_archive")
    with tarfile.open(path,"r:gz") as t:
        for member in t.getmembers():
            rel=PurePosixPath(member.name)
            assert member.isfile() and not rel.is_absolute() and ".." not in rel.parts
            add(t.extractfile(member).read(),"original_inputs:"+member.name)
    expected_fixtures={
      "proof.original.json":"eedf8f915307eaec32e64e715cb34f578fb6b24d46b24e91f2fc6157a8fc637f",
      "receipt.original.json":"bd7061a212e7bd4c4780bd84069d38f632e4810117309a29fbc3e7e315ea2fa3",
      "replay-receipt.original.json":"ab5919d831582e3a4b4840aea4b804f7c437b5cb1f63f736e7581e7f935c08e6"}
    for name,expected in expected_fixtures.items():
        path=a.fixtures/"tests/fixtures/hia_release_terminal_component"/name;raw=path.read_bytes()
        assert digest(raw)==expected;add(raw,"pinned_git_base_fixture:"+str(path.relative_to(a.fixtures)))
        input_pins[name]={"bytes":len(raw),"sha256":expected,"git_ref":"8d2cb6168d03ab03a3a0fc525342efef29c478e8"}
    recovered=[];missing=[];source_rows=[];members={}
    for row in manifest["files"]:
        found=index.get((row["bytes"],row["sha256"]))
        if found is None:missing.append(row);continue
        raw,origin=found;members["verified-members/"+row["path"]]=raw
        recovered.append(dict(row,recovered_from=origin))
    for row in closure["files"]:
        raw,origin=index[(row["bytes"],row["sha256"])]
        members["reconstructed-final-source/"+row["path"]]=raw
        source_rows.append(dict(row,recovered_from=origin))
    assert len(recovered)==301 and len(missing)==1 and len(source_rows)==656
    assert missing[0]["path"]=="runtime-cohort-final-source.tar.gz"
    summary={"schema":"cohort-native-preservation-source-reconstruction-v1",
      "created_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
      "source_base":closure["base_commit"],"original_member_count":len(manifest["files"]),
      "original_members_fully_verified":len(recovered),"missing_original_members":missing,
      "expected_final_source_files":len(closure["files"]),"final_source_contents_fully_verified":len(source_rows),
      "original_full_archive_recovered":False,"original_nested_source_archive_recovered":False,
      "original_full_archive_sha256":"ba28c6041712587f4635925d1d6cd14d8789d0ce9def75a08eb4f7ee2dd6a935",
      "source_content_identity_only":True,"source_file_metadata_identity_claimed":False,
      "new_native_build_or_tests":False,"live_services_or_models_changed":False,
      "input_pins":input_pins,"recovery_source_sha256":digest(Path(__file__).read_bytes())}
    members["ORIGINAL_EVIDENCE_MANIFEST_V4.json"]=original_manifest_raw
    members["FINAL_SOURCE_CLOSURE.json"]=final_closure_raw
    members["RECOVERY_SUMMARY.json"]=canonical(summary)
    members["RECOVERED_MEMBER_INDEX.json"]=canonical(recovered)
    members["RECONSTRUCTED_SOURCE_INDEX.json"]=canonical(source_rows)
    members["reconstruct_evidence.py"]=Path(__file__).read_bytes()
    archive=a.output/"Hepta_Cohort_Verified_Members_And_Reconstructed_Source_20261217.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name,raw in sorted(members.items()):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100600<<16;z.writestr(info,raw)
    with zipfile.ZipFile(archive) as z:
        assert set(z.namelist())==set(members)
        for name,raw in members.items():assert digest(z.read(name))==digest(raw)
    summary["new_archive"]={"name":archive.name,"bytes":archive.stat().st_size,"sha256":digest(archive.read_bytes()),
                            "members":len(members),"all_members_roundtrip_verified":True}
    (a.output/"RECOVERY_SUMMARY.json").write_bytes(canonical(summary))
    print(json.dumps(summary,sort_keys=True))


if __name__=="__main__":main()
