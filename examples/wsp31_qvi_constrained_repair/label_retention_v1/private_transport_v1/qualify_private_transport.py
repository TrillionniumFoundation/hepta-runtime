"""Finite synthetic transport checks: no science, network or private-array reads."""
from pathlib import Path
import copy
import hashlib
import json
import os
import tempfile
import traceback

ROOT=Path("/home/qian-qi/qvi_readout_20261214_5177_v1/wsp31_repair_20261214_v1/label_retention_private_transport_v1")
EXPECTED_PAYLOAD_SHA256="a19833a20da9866d16253677afe1c5e1ba2911fe7970d2c02f1c759db3cc1a02"
TEST_NAMES=('source_config_binding','valid_four_file_mount','wrong_request_rejected',
            'wrong_manifest_rejected','changed_file_rejected','extra_file_rejected',
            'symlink_file_rejected','missing_guard_environment_rejected','ambiguous_mount_rejected',
            'additional_attestation_field_rejected')

def sha(value):
    return hashlib.sha256(value).hexdigest()

def save(path,value):
    with path.open('x') as stream:
        json.dump(value,stream,indent=2,sort_keys=True,allow_nan=False);stream.write('\n')

def main():
    os.umask(0o077)
    save(ROOT/'TRANSPORT_CONTROL_ATTEMPT.json',{'schema':'wsp31-label-transport-control-attempt-v1',
         'tests':list(TEST_NAMES),'maximum_invocations':1,'scientific_solver_calls':0,
         'scientific_model_calls':0,'actual_private_file_reads':0,'network_calls':0})
    outcomes=[]
    try:
        source=(ROOT/'cloud_payload.py').read_bytes()
        if sha(source)!=EXPECTED_PAYLOAD_SHA256:
            raise AssertionError('Frozen transport source differs')
        space={'__name__':'wsp31_label_transport_control','__file__':str(ROOT/'cloud_payload.py')}
        exec(compile(source,str(ROOT/'cloud_payload.py'),'exec'),space)
        cfg=json.loads((ROOT/'CLOUD_TRANSPORT_PINS.json').read_bytes())
        assert space['CONFIG']==cfg
        assert len(cfg['source_files'])==67 and len(cfg['original_public_inputs'])==14
        assert cfg['request']['baseline_forward_calls']==0
        assert cfg['request']['maximum_oracle_batch_calls']==236
        outcomes.append({'name':TEST_NAMES[0],'passed':True})
        with tempfile.TemporaryDirectory(prefix='wsp31-label-synthetic-mount-') as temporary:
            top=Path(temporary);mount_base=top/'kaggle/input';mount_base.mkdir(parents=True)
            cwd=top/'working';cwd.mkdir()
            slug='hepta-input-'+'a'*24
            root=mount_base/slug;root.mkdir()
            test_cfg=copy.deepcopy(cfg)
            fixture_bodies={}
            for index,row in enumerate(test_cfg['retained_private_inputs']['files']):
                body=bytes([17+index])*row['bytes']
                fixture_bodies[row['name']]=body
                (root/row['name']).write_bytes(body)
                row['sha256']=sha(body)
            space['CONFIG']=test_cfg
            def mapped_path(value):
                value=str(value)
                if value=='/kaggle/input':return mount_base
                if value=='/kaggle/input/datasets':return mount_base/'datasets'
                return Path(value)
            space['Path']=mapped_path
            attest=cwd/'hepta-input-attestation.json'
            value={'schema':'hepta-input-attestation-v1','request_id':cfg['request']['request_id'],
                   'intent_sha256':'1'*64,
                   'manifest_sha256':cfg['retained_private_inputs']['manifest_sha256'],
                   'dataset_ref':'synthetic_owner/'+slug,
                   'files':test_cfg['retained_private_inputs']['files'],
                   'all_file_bytes_verified':True,'before_task_execution':True}
            def write_attestation():
                attest.write_text(json.dumps(value,sort_keys=True)+'\n')
            write_attestation()
            keys=('HEPTA_PRIVATE_INPUT_ROOT','HEPTA_PRIVATE_INPUT_ATTESTATION')
            saved={k:os.environ.get(k) for k in keys}
            os.environ[keys[0]]=str(root);os.environ[keys[1]]=str(attest)
            check=space['validate_private_mount']
            def rejected(name):
                try:check(cwd)
                except (ValueError,OSError):outcomes.append({'name':name,'passed':True})
                else:raise AssertionError(name+' did not reject')
            try:
                found,binding=check(cwd)
                assert found==root and binding['exactly_four_files'] and binding['total_bytes']==2604915
                outcomes.append({'name':TEST_NAMES[1],'passed':True})
                value['request_id']='different-request';write_attestation()
                rejected(TEST_NAMES[2])
                value['request_id']=cfg['request']['request_id']
                value['manifest_sha256']='2'*64;write_attestation()
                rejected(TEST_NAMES[3])
                value['manifest_sha256']=cfg['retained_private_inputs']['manifest_sha256'];write_attestation()
                name=test_cfg['retained_private_inputs']['files'][0]['name']
                body=fixture_bodies[name]
                (root/name).write_bytes(b'X'+body[1:])
                rejected(TEST_NAMES[4]);(root/name).write_bytes(body)
                (root/'undeclared.bin').write_bytes(b'x')
                rejected(TEST_NAMES[5]);(root/'undeclared.bin').unlink()
                (root/name).unlink();target=top/'synthetic_symlink_target';target.write_bytes(body)
                (root/name).symlink_to(target)
                rejected(TEST_NAMES[6]);(root/name).unlink();(root/name).write_bytes(body)
                del os.environ[keys[0]]
                rejected(TEST_NAMES[7]);os.environ[keys[0]]=str(root)
                ambiguous=mount_base/'synthetic_owner'/slug;ambiguous.mkdir(parents=True)
                rejected(TEST_NAMES[8]);ambiguous.rmdir();ambiguous.parent.rmdir()
                value['unexpected']=True;write_attestation()
                rejected(TEST_NAMES[9]);del value['unexpected'];write_attestation()
            finally:
                for key,old in saved.items():
                    if old is None:os.environ.pop(key,None)
                    else:os.environ[key]=old
        assert [row['name'] for row in outcomes]==list(TEST_NAMES)
        status='PASS'
        failure=None
    except BaseException as error:
        status='FAIL';failure={'type':type(error).__name__,'message':str(error),
                               'traceback':traceback.format_exc()}
    result={'schema':'wsp31-label-private-transport-control-v1','status':status,'checks':outcomes,
            'passed':sum(row['passed'] for row in outcomes),'planned':len(TEST_NAMES),
            'payload_sha256':EXPECTED_PAYLOAD_SHA256,'source_sha256':sha(Path(__file__).read_bytes()),
            'scientific_solver_calls':0,'scientific_model_calls':0,'actual_private_file_reads':0,
            'actual_arrays_deserialized':0,'network_calls':0,'cloud_route_evaluations':0,
            'cloud_plans':0,'private_uploads':0,'cloud_science_executions':0,
            'science_qualification_repeated':False,'failure':failure}
    save(ROOT/'TRANSPORT_CONTROL_QUALIFICATION.json',result)
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if status=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
