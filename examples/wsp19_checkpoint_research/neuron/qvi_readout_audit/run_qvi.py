"""Fixed original-QVI replay and ten-arm head audit. No test-driven choices."""
import os
for _name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS','VECLIB_MAXIMUM_THREADS'):
    os.environ[_name]='1'
import argparse
import io
import json
from pathlib import Path
import platform
import sys
import time
import traceback
import numpy as np
from qvi_io import NATIVE,feature_batches,module,prepare_inputs,read_official_test,require,save,sha,unique_inputs,utc
from qvi_solver import encode_candidate,head_logits,paired,scores,solve_parent

PROTOCOL_SHA256='a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23'

def binary_write(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

def save_npz(path,arrays):
    buffer=io.BytesIO()
    np.savez_compressed(buffer,**arrays)
    binary_write(path,buffer.getvalue())

def source_identity(directory):
    seal_bytes=(directory/'SOURCE_SEALED.json').read_bytes()
    seal=json.loads(seal_bytes)
    for name,item in seal['files'].items():
        data=(directory/name).read_bytes()
        require(len(data)==item['bytes'] and sha(data)==item['sha256'],'runner source differs: '+name)
    return dict(source_seal_sha256=sha(seal_bytes),source_seal=seal)

def execute(args):
    directory=Path(__file__).resolve().parent
    output=Path(args.output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    started=time.perf_counter()
    receipt=dict(schema='qvi90-execution-receipt-v1',protocol_sha256=PROTOCOL_SHA256,
        started_utc=utc(),python=sys.version,platform=platform.platform(),numpy=np.__version__,
        input_audit_only=args.input_audit_only,official_test_read=False)
    try:
        require(sys.version_info[:2]==(3,12),'required Python3.12')
        require(np.__version__=='2.3.5','required NumPy2.3.5')
        protocol_bytes=(directory/'PROTOCOL_FROZEN.json').read_bytes()
        require(sha(protocol_bytes)==PROTOCOL_SHA256,'protocol hash differs')
        protocol=json.loads(protocol_bytes)
        receipt.update(source_identity(directory))
        save(output/'STARTED.json',receipt)
        inputs=prepare_inputs(protocol,Path(args.cache).resolve())
        save(output/'INPUT_AUDIT.json',dict(protocol_sha256=PROTOCOL_SHA256,**inputs['audit']))
        if args.input_audit_only:
            save(output/'INPUT_AUDIT_COMPLETE.json',dict(receipt,completed_utc=utc(),seconds=time.perf_counter()-started,
                model_forward_executed=False,candidates_fitted=False,official_test_read=False))
            return
        oracle=module(inputs['cache']/(NATIVE+'fixtures/numpy_oracle.py'),'_qvi_original_numpy_oracle')
        anchor_result=oracle.forward(inputs['anchored_core'],inputs['anchor_sequence'],arm='qvi',spacing=.05,age_cells=8)
        anchor_error=float(np.max(abs(anchor_result['features'][0]-inputs['declared_phi_anchor'])))
        require(anchor_error<2e-10,'anchor feature export mismatch')
        features={}
        qualification={}
        batch=protocol['feature_extractor']['batch']
        for name in protocol['parents']:
            begin=time.perf_counter()
            f,logits,diagnostic=feature_batches(oracle,inputs['parents'][name]['params'],inputs['dev_unique'],batch)
            expected=inputs['retained'][name]['logits']
            error=logits-expected
            limits=protocol['old_fixture_qualification'][name]
            item=dict(rows=len(f),correct=int(np.sum(logits.argmax(1)==inputs['dev_labels'])),
                max_absolute_logit_error=float(np.max(abs(error))),rms_logit_error=float(np.sqrt(np.mean(error**2))),
                argmax_disagreements=int(np.sum(logits.argmax(1)!=expected.argmax(1))),
                seconds=time.perf_counter()-begin,**diagnostic)
            item['passed']=bool(item['correct']==limits['correct'] and item['argmax_disagreements']==0
                and item['max_absolute_logit_error']<=limits['max_absolute_logit_error_le']
                and item['rms_logit_error']<=limits['rms_logit_error_le']
                and item['maximum_mass_error']<protocol['old_fixture_qualification']['maximum_mass_error_lt'])
            require(np.array_equal(head_logits(f,inputs['parents'][name]['params'],batch),logits),'cached-head expression differs from original oracle')
            qualification[name]=item
            features[name]={'development':f}
            print(json.dumps(dict(stage='old_fixture',parent=name,result=item)),flush=True)
        save(output/'OLD_FIXTURE_QUALIFICATION.json',dict(protocol_sha256=PROTOCOL_SHA256,
            source='original pinned NumPy oracle, not Rust crate execution',anchor_feature_max_error=anchor_error,parents=qualification))
        require(all(row['passed'] for row in qualification.values()),'old development fixture qualification failed')
        fit_rows=inputs['rows'][inputs['fit_indices']]
        labels={'fit':fit_rows[:,-1].astype(np.int64),'development':inputs['dev_labels'].astype(np.int64)}
        fit_unique=unique_inputs(fit_rows)
        systems={}
        model_params={}
        patches={}
        feature_diagnostics={}
        packet_arrays={}
        for name in protocol['parents']:
            parent=inputs['parents'][name]
            begin=time.perf_counter()
            f,unused_logits,diagnostic=feature_batches(oracle,parent['params'],fit_unique,batch)
            features[name]['fit']=f
            feature_diagnostics[name]=dict(fit=diagnostic,fit_seconds=time.perf_counter()-begin)
            system=solve_parent(f,labels['fit'],parent['params'],protocol)
            systems[name]=system
            model_params[name]={'parent':parent['params']}
            binary_write(output/'models'/(name+'__parent.hcsnq'),parent['bytes'])
            for arm,delta in system['deltas'].items():
                encoded,params,metadata=encode_candidate(parent,delta,system,arm,inputs['fmt'],protocol)
                binary_write(output/'models'/(name+'__'+arm+'.hcsnq'),encoded)
                model_params[name][arm]=params
                patches[name+'__'+arm]=metadata
            packet=system['G'].astype('<f8').tobytes()+system['B'].T.astype('<f8').tobytes()
            require(len(packet)==1368,'LDLT packet bytes')
            binary_write(output/'packets'/(name+'.ldlt9.f64le'),packet)
            for key in ('G','B','mu','scale','theta0','parent_readout','parent_offset','delta_direct','delta_gd'):
                packet_arrays[name+'__'+key]=system[key]
            print(json.dumps(dict(stage='fit_and_serialize',parent=name,solver=system['metadata'])),flush=True)
        save_npz(output/'fit_packets.npz',packet_arrays)
        save(output/'PATCH_PROGRAMS.json',dict(protocol_sha256=PROTOCOL_SHA256,programs=patches))
        save(output/'FIT_SOLVER_RESULTS.json',dict(protocol_sha256=PROTOCOL_SHA256,
            parents={name:system['metadata'] for name,system in systems.items()},feature_diagnostics=feature_diagnostics))
        require(len(patches)==8,'expected all eight edited candidates')
        sealed_files={}
        for path in sorted((output/'models').glob('*'))+sorted((output/'packets').glob('*'))+[output/'fit_packets.npz',output/'PATCH_PROGRAMS.json',output/'FIT_SOLVER_RESULTS.json']:
            raw=path.read_bytes()
            sealed_files[str(path.relative_to(output))]=dict(bytes=len(raw),sha256=sha(raw))
        save(output/'CANDIDATES_FROZEN.json',dict(protocol_sha256=PROTOCOL_SHA256,
            source_seal_sha256=receipt['source_seal_sha256'],frozen_utc=utc(),
            all_eight_edits_frozen=True,new_official_test_scores_seen=False,
            files=sealed_files,fit_rows=5999,old_development_rows=1495,official_test_read=False,
            feature_arrays_sha256={name:{split:sha(array.astype('<f8').tobytes()) for split,array in values.items()} for name,values in features.items()}))
        candidate_seal_sha256=sha((output/'CANDIDATES_FROZEN.json').read_bytes())
        print(json.dumps(dict(stage='candidates_frozen',sha256=candidate_seal_sha256)),flush=True)
        official,official_receipt=read_official_test(protocol,output,candidate_seal_sha256)
        require(np.array_equal(official['pendigits.tra'],inputs['rows']),'official train does not match original archive')
        receipt['official_test_read']=True
        save(output/'OFFICIAL_DATA_RECEIPT.json',dict(protocol_sha256=PROTOCOL_SHA256,**official_receipt))
        test_rows=official['pendigits.tes']
        labels['official_test']=test_rows[:,-1].astype(np.int64)
        test_unique=unique_inputs(test_rows)
        for name in protocol['parents']:
            begin=time.perf_counter()
            f,unused_logits,diagnostic=feature_batches(oracle,inputs['parents'][name]['params'],test_unique,batch)
            features[name]['official_test']=f
            feature_diagnostics[name]['official_test']=diagnostic
            feature_diagnostics[name]['official_test_seconds']=time.perf_counter()-begin
            print(json.dumps(dict(stage='official_features_complete',parent=name,rows=len(f))),flush=True)
        feature_arrays={'fit_labels':labels['fit'],'dev_labels':labels['development'],'test_labels':labels['official_test']}
        for name in protocol['parents']:
            for split,key in [('fit','fit_features'),('development','dev_features'),('official_test','test_features')]:
                feature_arrays[name+'__'+key]=features[name][split]
        save_npz(output/'feature_cache.npz',feature_arrays)
        metrics={}
        prediction_arrays={}
        for name in protocol['parents']:
            metrics[name]={}
            for split in protocol['metrics']['splits']:
                summaries={}
                details={}
                for arm in protocol['arms_per_parent']:
                    logits=head_logits(features[name][split],model_params[name][arm],batch)
                    summaries[arm],details[arm]=scores(logits,labels[split])
                    summaries[arm]['logits_f64le_sha256']=sha(logits.astype('<f8').tobytes())
                    for key,value in details[arm].items():
                        if key!='logits':prediction_arrays[name+'__'+split+'__'+arm+'__'+key]=value
                for arm in protocol['arms_per_parent'][1:]:
                    summaries[arm]['paired_to_own_parent']=paired(details[arm],details['parent'])
                metrics[name][split]=summaries
        save_npz(output/'per_sample_scores.npz',prediction_arrays)
        results=dict(schema='qvi90-ten-arm-results-v1',protocol_sha256=PROTOCOL_SHA256,
            source_seal_sha256=receipt['source_seal_sha256'],candidate_seal_sha256=candidate_seal_sha256,
            completed_utc=utc(),total_seconds=time.perf_counter()-started,arms=10,
            source_scope=protocol['science_scope'],official_test_role=protocol['data']['official_test_role'],
            parents=metrics,old_fixture_qualification=qualification,feature_diagnostics=feature_diagnostics,
            solver={name:system['metadata'] for name,system in systems.items()},
            candidate_summary={name:{key:value for key,value in row.items() if key!='program'} for name,row in patches.items()},
            readout_comparison_scope='Same fixed-feature convex MSE+ridge objective; not the original full166 CE objective or trading return.',
            native_backend_scope='HIA will be checked separately against these sealed packets; it is not an added selected efficacy arm.')
        save(output/'RESULTS.json',results)
        files={str(path.relative_to(output)):dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes()))
            for path in sorted(output.rglob('*')) if path.is_file()}
        save(output/'MANIFEST.json',dict(protocol_sha256=PROTOCOL_SHA256,files=files))
        save(output/'COMPLETE.json',dict(receipt,status='complete',completed_utc=utc(),
            candidate_seal_sha256=candidate_seal_sha256,results_sha256=sha((output/'RESULTS.json').read_bytes()),
            manifest_sha256=sha((output/'MANIFEST.json').read_bytes()),total_seconds=time.perf_counter()-started))
        print(json.dumps(dict(stage='complete',results_sha256=sha((output/'RESULTS.json').read_bytes()))),flush=True)
    except BaseException as error:
        save(output/'FAILURE.json',dict(receipt,status='failed',failed_utc=utc(),seconds=time.perf_counter()-started,
            error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc()))
        raise

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache',required=True)
    parser.add_argument('--output',required=True)
    parser.add_argument('--input-audit-only',action='store_true',help='Verify source/model/data identities only; no forward, fitting or official test.')
    execute(parser.parse_args())
