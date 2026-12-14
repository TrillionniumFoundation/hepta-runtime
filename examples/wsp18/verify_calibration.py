"""Read-only 935-row source-v3 parity with the original deployment receipts.

The same-probability check isolates native calibration arithmetic. A separate
complete native scorer call from pinned post-LN Z includes F32 softmax error.
No encoder run, profile fit, candidate selection or production change occurs.
"""
import base64,hashlib,json,math,os,struct,subprocess,sys,time,zlib
from pathlib import Path
os.environ.update(OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1')
import numpy as np

ADAPTER='94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
META='4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9'
PROFILE='3564934514cf804e67e3dcdc709ff88724cf7fb5a8e7f083103488d0f0aeed39'
REFERENCE='499dab0715d97334e07554e3b80eff38e9d9d3d48d3811ba75a0bd0e61017189'
PANEL='2e40aa4c76424b1ba1baa18b4d71ad84e18413f6e3f97a6d6c5b3d27ac06aab5'
BASE='9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204'
SHA=lambda b:hashlib.sha256(b).hexdigest()

def main(cfg):
    os.umask(0o077);start=time.perf_counter();root=Path(cfg['root']);out=Path(cfg['output'])
    out.mkdir(mode=0o700,exist_ok=False)
    meta_path=Path(cfg['adapter']).parent/'candidate.json';metadata=meta_path.read_bytes()
    assert SHA(metadata)==META and SHA(Path(cfg['adapter']).read_bytes())==ADAPTER
    profile=json.loads(metadata)['price_calibration']
    canonical=json.dumps(profile,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    assert SHA(canonical)==PROFILE
    (out/'source_profile.json').write_bytes(canonical)
    reference=Path(cfg['reference']);assert SHA(reference.read_bytes())==REFERENCE
    packet=(root/'panel02.bin').read_bytes();assert SHA(packet)==PANEL
    n=struct.unpack('<Q',packet[8:16])[0];panel=json.loads(packet[16:16+n]);records=panel['records']
    with np.load(reference,allow_pickle=False)as z:
        assert np.array_equal(z['ix'],[r['slot']for r in records])
        original=z['original_raw_probs'].copy();target=z['original_calibrated'].copy();torch_logits=z['original_logits'].copy()
    raw=original.astype('<f8').tobytes();(out/'original_probabilities.f64').write_bytes(raw)
    binary=Path(cfg['binary']);binary_sha=SHA(binary.read_bytes())
    command=dict(base=cfg['base'],adapter=cfg['adapter'],panel=str(root/'panel02.bin'),
        profile=str(out/'source_profile.json'),metadata=str(meta_path),
        probabilities=str(out/'original_probabilities.f64'),output=str(out/'native'),
        base_sha256=BASE,adapter_sha256=ADAPTER,panel_sha256=PANEL,profile_sha256=PROFILE,
        metadata_sha256=META,probabilities_sha256=SHA(raw))
    (out/'native_config.private.json').write_text(json.dumps(command,indent=2)+'\n')
    t=time.perf_counter();run=subprocess.run([str(binary)],input=json.dumps(command),text=True,capture_output=True)
    elapsed=time.perf_counter()-t;(out/'native.stdout').write_text(run.stdout);(out/'native.stderr').write_text(run.stderr)
    assert run.returncode==0,run.stderr
    native=json.loads(run.stdout)
    def array(name):return np.fromfile(out/'native'/name,dtype='<f8').reshape(935,7)
    same=array('same_input.f64');full=array('native_calibrated.f64');p=array('native_raw.f64');logits=array('native_logits.f64')
    assert np.array_equal(same,target),'Native source-v3 apply differs on identical Torch probability input'
    errors=dict(raw_logits_max_abs=float(abs(logits-torch_logits).max()),raw_probability_max_abs=float(abs(p-original).max()),
        calibrated_probability_max_abs=float(abs(full-target).max()))
    assert errors['raw_logits_max_abs']<=1e-4 and errors['raw_probability_max_abs']<=1e-5 and errors['calibrated_probability_max_abs']<=1e-6
    assert np.array_equal(full.argmax(1),target.argmax(1))
    B=np.array([panel['hours'][r['slot']//4]['phase']=='B'for r in records])
    def direction(rows):
        return np.array([sum(float(x)*m for x,m in zip(row,[-13,-6,-2,0,2,6,13]))for row in rows])
    a,b=direction(full),direction(target)
    native_cell=a>np.median(a[B]);target_cell=b>np.median(b[B]);flips=int((native_cell!=target_cell).sum())
    assert flips==0
    originals=json.loads((root/'native02/source_logits.json').read_bytes())
    assert np.asarray(originals).shape==logits.shape
    after=SHA(Path(cfg['adapter']).read_bytes())==ADAPTER and SHA(meta_path.read_bytes())==META
    assert after
    result=dict(schema='hepta.wsp.native-v3-parity.v1',rows=935,classes=7,
        same_probability_input_all_6545_outputs_bitwise_equal=bool(np.array_equal(same,target)),
        complete_native_scorer_and_softmax=errors,full_output_argmax_disagreements=0,
        full_output_median_partition_disagreements=flips,
        original_native_logits_bitwise_reproduced=bool(np.array_equal(logits,originals)),
        source_adapter_sha256=ADAPTER,candidate_metadata_sha256=META,profile_canonical_sha256=PROFILE,
        reference_npz_sha256=REFERENCE,reference_provenance='Actual pinned PyTorch F32 softmax and original Python production apply; separate contract audit',
        panel_sha256=PANEL,base_sha256=BASE,binary_sha256=binary_sha,
        verification_source_sha256=SHA(Path(__file__).read_bytes()),native_receipt=native,
        guards=dict(raw_logit_max=1e-4,raw_probability_max=1e-5,calibrated_probability_max=1e-6,same_probability_bitwise=True),
        source_unchanged=after,profile_refitted=False,original_training_rows=32,
        planning_menu_changed=False,encoder_rerun=False,production_eligible=False,
        forward_seconds=elapsed,total_seconds=time.perf_counter()-start,
        boundary='Complete original source price output from cached post-LayerNorm Z. Edited adapters cannot inherit this source profile.')
    encoded=(json.dumps(result,indent=2,allow_nan=False)+'\n').encode();(out/'result.json').write_bytes(encoded)
    print('AGGREGATE',SHA(encoded),base64.b64encode(zlib.compress(encoded,9)).decode(),flush=True)

if __name__=='__main__':main(json.load(sys.stdin))
