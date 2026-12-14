"""Write the sealed positive-margin candidate with the qualified HIA primitive."""
from pathlib import Path
import argparse,copy,gzip,hashlib,json,struct,sys,time
HERE=Path(__file__).resolve().parent
EXPECTED='56ce773e13bfa97e8a35266dacb1b222b24380195967adaa8b89e839274f4ad2'
def sha(x):return hashlib.sha256(x).hexdigest()
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--native-dir',type=Path,required=True)
    args=parser.parse_args();native_dir=args.native_dir.resolve();start=time.perf_counter()
    qualification=json.loads((native_dir/'evidence/qualification.json').read_text())
    for name in ('qualify.py','word_patch.pseudo','word_patch.hepta'):
        if sha((native_dir/name).read_bytes())!=qualification['source_sha256'][name]:raise ValueError('native source drift')
    if sha((native_dir/'target/r1/word_patch.so').read_bytes())!=qualification['native_image_sha256']:raise ValueError('native image drift')
    sys.path.insert(0,str(native_dir));from qualify import NativePatch,canonical,head_bytes,patch,unpack_words
    baseline_path=HERE.parent/'fit53_historical/value_edit/inputs/fit_53_A.json.gz'
    child_path=HERE/'private/positive_margin_qp_checkpoint.json.gz'
    original_file,child_file=baseline_path.read_bytes(),child_path.read_bytes()
    base_raw=gzip.decompress(original_file);child_raw=gzip.decompress(child_file)
    if sha(base_raw)!='608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937' or sha(child_raw)!=EXPECTED:raise ValueError('model identity')
    result=json.loads((HERE/'RESULTS.json').read_text())
    if not result['accepted_on_old1004'] or result['candidate']['serialized_checkpoint_sha256']!=EXPECTED:raise ValueError('no sealed accepted candidate')
    base_model,child_model=json.loads(base_raw),json.loads(child_raw)
    base,child=head_bytes(base_model),head_bytes(child_model)
    original_words,new_words=unpack_words(base),unpack_words(child)
    records=[(i,a,b) for i,(a,b) in enumerate(zip(original_words,new_words)) if a!=b]
    if [r[0] for r in records]!=list(range(98)):raise ValueError('declared support drift')
    engine=NativePatch(native_dir/'target/r1');output=engine.apply(base,patch(records))
    if output!=child or output[98*8:]!=base[98*8:]:raise ArithmeticError('native candidate bytes')
    restored=engine.apply(output,patch([(i,b,a) for i,a,b in records]))
    if restored!=base:raise ArithmeticError('inverse failed')
    rebuilt=copy.deepcopy(base_model);values=struct.unpack('<196d',output)
    for row in range(4):
        rebuilt['network']['w2'][row]=list(values[row*49:row*49+48]);rebuilt['network']['b2'][row]=values[row*49+48]
    if canonical(rebuilt)!=child_raw:raise ArithmeticError('complete canonical candidate differs')
    if baseline_path.read_bytes()!=original_file or child_path.read_bytes()!=child_file:raise ArithmeticError('input file mutation')
    report=dict(status='pass',candidate_sha256=EXPECTED,native_image_sha256=qualification['native_image_sha256'],hia_source_sha256=qualification['source_sha256']['word_patch.hepta'],script_sha256=sha(Path(__file__).read_bytes()),successful_native_calls=2,changed_words=98,all_196_words_restored=True,restored_bytes=1568,base_head_sha256=sha(base),native_candidate_head_sha256=sha(output),reconstructed_json_sha256=sha(canonical(rebuilt)),forward_patch_sha256=sha(patch(records)),third_Q_and_B_words_unchanged=True,source_files_unchanged=True,new_quality_evaluation=False,scope='Exact HIA apply/inverse of a previously sealed positive-margin checkpoint; host schema and JSON operations, no HIA full model forward or production adoption.',wall_seconds=time.perf_counter()-start)
    with (HERE/'NATIVE_CHECK.json').open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(report))
if __name__=='__main__':main()
