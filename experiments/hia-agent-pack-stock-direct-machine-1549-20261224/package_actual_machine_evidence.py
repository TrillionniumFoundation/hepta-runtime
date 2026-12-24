#!/usr/bin/env python3
"""Package observed finite scalar artifacts; redact only private output path spellings."""
import argparse,copy,gzip,hashlib,json,stat,zipfile
from pathlib import Path

def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def wire(x):return (json.dumps(x,sort_keys=True,indent=2)+'\n').encode()

def main():
    p=argparse.ArgumentParser();p.add_argument('--actual',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();actual,out=a.actual.resolve(strict=True),a.output.resolve(strict=True);raw=(actual/'ACTUAL_MACHINE_EXAMPLE_REPORT.json').read_bytes();report=json.loads(raw);assert report['actual_positive_x86_64_machine_calls']==297 and report['actual_original_VM_traps_preserved_not_executed_natively']==23 and report['actual_linux_aarch64_direct_objects_not_executed']==5;public=copy.deepcopy(report);members={};redacted=[]
    for row in public['actual_rows']:
        stem=Path(row['source_path']).stem
        for filename,receipt,reference in (('program.x86_64.o',row['stock_object_receipt'],row['direct_x86_64_object']),('program.x86_64.so',row['stock_linked_shared_receipt'],row['linked_shared']),('program.aarch64-linux.o',row['direct_linux_aarch64_object']['stock_receipt'],row['direct_linux_aarch64_object']['object'])):
            path=actual/stem/filename;assert Path(receipt['output']).resolve(strict=True)==path and path.is_file() and not path.is_symlink();data=path.read_bytes();assert pin(data)==reference
            relative='machine_artifacts/'+stem+'/'+filename;members[relative]=data;receipt['output']=relative;redacted.append(relative)
    assert len(redacted)==15 and '/workspace/' not in json.dumps(public) and '/home/' not in json.dumps(public) and '/tmp/' not in json.dumps(public)
    public['private_receipt_output_path_redaction_count']=len(redacted);public['original_private_raw_report_identity']=pin(raw);public['only_receipt_output_paths_rewritten_to_bundle_relative_member_names']=True
    manifest={'schema':'hepta.audit.agent-pack-stock-direct-machine-artifacts.v1','scope':'exact pure source-generated machine objects and linked scalar fixtures; archive data only, no installation','members':{k:pin(v) for k,v in sorted(members.items())},'actual_x86_64_positive_machine_calls':297,'aarch64_linux_objects_not_executed':5,'native_traps_not_executed':23}
    members['ARTIFACT_MANIFEST.json']=wire(manifest);archive=out/'PURE_MACHINE_ARTIFACTS.zip';assert not archive.exists()
    with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,data in sorted(members.items()):
            i=zipfile.ZipInfo(name,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|0o644)<<16;i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,data,compresslevel=9)
    with zipfile.ZipFile(archive) as z:
        assert sorted(z.namelist())==sorted(members)
        for name,data in members.items():assert z.read(name)==data and (z.getinfo(name).external_attr>>16)&0o777==0o644
    public_raw=wire(public);z=gzip.compress(public_raw,compresslevel=9,mtime=0);(out/'ACTUAL_MACHINE_REPORT_PUBLIC.json.gz').write_bytes(z)
    summary={k:v for k,v in report.items() if k!='actual_rows'};summary.update(public_report=pin(public_raw),public_compressed_report=pin(z),original_private_report=pin(raw),actual_machine_artifact_zip=pin(archive.read_bytes()),actual_binary_members=15,actual_archive_member_readback=True,redacted_output_path_count=15,examples=[{'source':r['source_path'],'actual_positive_calls':r['actual_stock_VM_positive_cases'],'actual_checked_traps_not_executed':r['actual_expected_VM_traps_not_executed_natively'],'x86_64_object':r['direct_x86_64_object'],'x86_64_text':r['direct_x86_64_text'],'x86_64_shared':r['linked_shared'],'actual_loaded_symbol_pre_post':r['isolated_machine_test']['loaded_symbol_pre_post'],'loaded_mapping_permissions':r['isolated_machine_test']['loaded_mapping_permissions'],'aarch64_linux_object_not_executed':r['direct_linux_aarch64_object']['object']} for r in report['actual_rows']]);(out/'PUBLIC_SUMMARY.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');(out/'ARTIFACT_MANIFEST.json').write_bytes(wire(manifest));print(json.dumps({'actual_binary_members':len(redacted),'archive':summary['actual_machine_artifact_zip'],'public_report':summary['public_report'],'private_raw_report':summary['original_private_report']},sort_keys=True),flush=True)
if __name__=='__main__':main()
