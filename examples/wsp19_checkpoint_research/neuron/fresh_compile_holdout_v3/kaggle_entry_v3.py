"""Generic v3 entry: pin every downloaded file and retain early failure receipts."""
from pathlib import Path
import argparse,datetime,hashlib,json,os,re,subprocess,sys,tempfile,time,traceback,urllib.request
EXPECTED_FILES = {'PROTOCOL_V3_FROZEN.json': '64b3fb61eed3c1e04a295f5f461847e8c73cf28a7f93bfdd3b60d62518a09ce1', 'PATCH_PROGRAMS.json': '1051593551f0aa0b26a09eb706d74b66f22d36f5c85aaf2d74506e8f4050b41b', 'POSITIVE_MARGIN_PROVENANCE.json': '20c823f3cd9095b4780dd9ab25f31c4356d0963ce1fba31df77174f4359654c7', 'apply_weight_program.py': 'b955ea18d2f1e14d58b3838ef0ff923b68b9100d3276b6b0a382dffb74ce7c86', 'fetch_source_bundle.py': 'fe700d2a7ff713123c216dd9a125deb33105e58709807d0a03318eccf550e1e6', 'legacy_holdout.py': '841aad7bf946dd5485760b1883df2ffb6d3a081e56dff9958584f4e23166c484', 'run_holdout_v3.py': 'edb2ef9290b5c45f663b2d01d079602a6c1abe7fb5230ec7004ece6fa996c015', 'requirements.txt': '1668a3152e33680d94637b13421c15e68bd97cd8701f7f555c691f5bc5c0b9f3'}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runner-commit',required=True)
    parser.add_argument('--runtime-commit',default='01487bc6076a23e72d5a447d37a15752ef4efe8b')
    parser.add_argument('--output',required=True)
    args=parser.parse_args();start=time.perf_counter();output=Path(args.output)
    output.mkdir(parents=True,exist_ok=False)
    def receipt(name,record):
        with (output/name).open('x') as stream:json.dump(record,stream,indent=2,sort_keys=True);stream.write('\n')
    receipt('LAUNCHER_STARTED.json',dict(schema='fit53-v3-launcher',runner_commit=args.runner_commit,runtime_commit=args.runtime_commit,
        utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),python=sys.version,expected_python='3.12',
        launcher_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),child_output_directory='run',
        new_schedule_generation_started=False,full_checkpoint_upload=False,public_derived_sparse_programs=True))
    stage='input_and_python_version_check';child_started=False;identities={}
    try:
        if not all(re.fullmatch(r'[0-9a-f]{40}',x) for x in (args.runner_commit,args.runtime_commit)):
            raise ValueError('immutable full commits required')
        if sys.version_info[:2]!=(3,12):raise RuntimeError('frozen v3 requires Python3.12; no new schedule generated')
        base='https://raw.githubusercontent.com/TrillionniumFoundation/hepta-runtime/'+args.runner_commit+'/examples/wsp19_checkpoint_research/neuron/fresh_compile_holdout_v3/'
        with tempfile.TemporaryDirectory(prefix='hepta_holdout_v3_launcher_',dir='/tmp') as temporary:
            root=Path(temporary);code=root/'code';code.mkdir();stage='pinned_public_code_and_sparse_program_download'
            for name,expected in EXPECTED_FILES.items():
                request=urllib.request.Request(base+name,headers={'User-Agent':'Hepta-fit53-frozen-v3/1'})
                with urllib.request.urlopen(request,timeout=30) as response:data=response.read(2097153)
                if len(data)>2097152:raise ValueError('public file exceeds bound')
                digest=hashlib.sha256(data).hexdigest()
                if digest!=expected:raise ValueError('pinned public file differs: '+name)
                (code/name).write_bytes(data);identities[name]=digest
            deps=root/'deps';stage='pinned_dependency_install'
            with (output/'dependency_install.log').open('x') as log:
                subprocess.run([sys.executable,'-m','pip','install','--disable-pip-version-check','--no-cache-dir',
                    '--target',str(deps),'-r',str(code/'requirements.txt')],check=True,stdout=log,stderr=subprocess.STDOUT)
            environment=dict(os.environ);environment.pop('PYTHONHOME',None);environment['PYTHONPATH']=str(deps)
            for key in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):environment[key]='1'
            command=[sys.executable,str(code/'run_holdout_v3.py'),'--runtime-commit',args.runtime_commit,'--output',str(output/'run')]
            stage='exact_transport_then_old_qualification_then_fixed_holdout';child_started=True
            status=subprocess.run(command,env=environment).returncode
            receipt('LAUNCHER_RECEIPT.json',dict(runner_commit=args.runner_commit,runtime_commit=args.runtime_commit,
                code_and_program_sha256=identities,complete_launcher_wall_seconds=time.perf_counter()-start,
                child_return_code=status,includes_dependency_install_and_download=True,full_checkpoint_upload=False))
            if status:raise RuntimeError('v3 child failed closed; collect run/FAILURE.json and preceding evidence')
    except BaseException as error:
        receipt('LAUNCHER_FAILURE.json',dict(status='incomplete_fail_closed',stage=stage,error_type=type(error).__name__,
            message=str(error),traceback=traceback.format_exc(),python=sys.version,expected_python='3.12',
            runner_commit=args.runner_commit,runtime_commit=args.runtime_commit,code_and_program_sha256=identities,
            child_started=child_started,new_schedule_generation_possible=child_started,no_parameter_repair_or_retuning=True,
            elapsed_wall_seconds=time.perf_counter()-start))
        raise

if __name__=='__main__':main()
