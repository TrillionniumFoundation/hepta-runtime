"""Freeze one selected_direct native bridge, without selecting or evaluating."""
from pathlib import Path
import ast
import json
import os
import sys

HERE=Path(__file__).resolve().parent
F64=HERE.parent/'f64_patch_v1'
sys.path.insert(0,str(F64))
import p641
import science_binding

SCIENCE=Path('/workspace/scratch/e04463665915/neuron_audit/head147_v3_local_run/evaluate/work-head147-v3-evaluate/experiment')


def main():
    os.umask(0o077)
    prepared=HERE/'prepared';prepared.mkdir(mode=0o700,exist_ok=False)
    names={'before':'FULL_BASE.private.json.gz','candidate':'full/selected_direct.private.json.gz',
           'learner':'selected_direct.private.json.gz','recipe':'selected_direct.delta.f64le',
           'seal':'CANDIDATES_SEALED.json','materialization':'FULL_MATERIALIZATION.json',
           'result':'RESULT.json','rollback':'RESEARCH_ROLLBACK_RECEIPT.json'}
    files={key:(SCIENCE/name).read_bytes() for key,name in names.items()}
    binding=science_binding.check(files)
    def desc(path):return {'path':str(path),**p641.pin(path.read_bytes())}
    copies,originals={},{}
    for key,name in names.items():
        suffix='.private.json.gz' if key in ('before','candidate','learner') else '.f64le' if key=='recipe' else '.json'
        target=prepared/(key+suffix);target.write_bytes(files[key]);copies[key]=desc(target);originals[key]=desc(SCIENCE/name)
    old=p641.network_bytes(p641.decode(files['before']));stage=p641.network_bytes(p641.decode(files['candidate']))
    radius='708199901541993/1125899906842624'
    rebuilt,receipt=p641.materialize(files['before'],stage,radius)
    assert rebuilt==files['candidate'] and receipt['actual_norm_squared']==binding['actual_norm_squared']
    patch=p641.patch(old,stage)
    workload={'schema':'hepta.hia.agent.workload.v2',
              'foreign_buffer_exports':[{'function':p641.FUNCTION,'max_buffer_bytes':p641.ABI_LIMIT}],
              'cases':[{'function':p641.FUNCTION,'arguments':[{'bytes_hex':patch.hex()},{'bytes_hex':old.hex()}],
                        'expected':{'status':'returned','values':[0],'buffers':[
                            {'argument':0,'kind':'readbuf','byte_length':len(patch),'sha256':p641.pin(patch)['sha256']},
                            {'argument':1,'kind':'mutbuf','byte_length':len(stage),'sha256':p641.pin(stage)['sha256']}]}}],
              'warmup_iterations':0,'repetitions':1}
    for name,raw in [('BEFORE.f64le',old),('STAGE.f64le',stage),('WORKLOAD.json',p641.canonical(workload)),('SCIENCE_BINDING.json',p641.canonical(binding))]:
        (prepared/name).write_bytes(raw)
    qualified=json.loads((F64/'prepared/PROTOCOL.json').read_bytes());profile=json.loads((F64/'run_q1/TYPED_PROFILE.json').read_bytes())
    sources=dict(qualified['sources'])
    for path in sorted(HERE.glob('*.py')):
        ast.parse(path.read_bytes());sources['bridge/'+path.name]=desc(path)
    for key,value in copies.items():sources['science/'+key]=value
    protocol={'schema':'hepta.p641-predeclared-v3-candidate-bridge.v1','sources':sources,
              'worker_files':qualified['worker_files'],'worker_source':qualified['worker_source'],
              'hepta_source':qualified['hepta_source'],'hepta_identity':qualified['hepta_identity'],
              'kernel_source':qualified['kernel_source'],'qualified_native_image':profile['native_image'],
              'qualified_functional_result':desc(F64/'run_q1/RESULT.json'),
              'science_files':copies,'science_originals':originals,'science_binding':binding,
              'before':copies['before'],'before_network':desc(prepared/'BEFORE.f64le'),'stage_network':desc(prepared/'STAGE.f64le'),
              'workload':desc(prepared/'WORKLOAD.json'),'radius':radius,'output':str(HERE/'run_q1'),
              'max_Core_calls':2,'max_admission_native_calls':2,'max_owned_native_calls':2,'max_total_native_calls':4,
              'wall_seconds':120,'new_Actor_calls':0,'new_quality_evaluations':0,'new_fit':False,
              'candidate_selection':'fixed selected_direct from sealed v3, including its negative quality outcome',
              'prior_quality_reuse':'only after actual returned native words materialize to exact full candidate bytes',
              'on_unknown':'retain original journal/profile/owner/request identity and inspect only; no replay',
              'production_adoption':False,'old_qualified_sources_changed':False}
    (prepared/'PROTOCOL.json').write_bytes(p641.canonical(protocol))
    print(json.dumps({'prepared':True,'protocol':desc(prepared/'PROTOCOL.json'),'candidate':science_binding.CANDIDATE,
                      'Core_calls':0,'native_calls':0,'Actor_calls':0},sort_keys=True))


if __name__=='__main__':main()
