"""One bounded ideal-ray enumeration; no checkpoint generation or model imports."""
import argparse,gzip,json,os,time,traceback
from pathlib import Path
from fractions import Fraction as F
from bounded_io import bound,canonical,digest,sha
from certified_log import Unresolved
from input_binding import load
from input_graphs import LAWS,action_hash
from ray_geometry import certify
from policy_cells import enumerate_cells
from finite_objective import evaluate,contrast,objective

ZERO_WORK=('model_forward_calls','hidden_audit_calls','LP_calls','gradient_updates',
    'native_calls','new_checkpoint_writes','parameter_installations','new_holdout','numeric_scale_grid_points')

def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def put(path,value):
    payload=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with path.open('xb') as f:f.write(payload);f.flush();os.fsync(f.fileno())
    syncdir(path.parent)
    return dict(bytes=len(payload),sha256=sha(payload))

def save_progress(out,stage,cost):
    temporary=out/'PROGRESS.tmp';target=out/'PROGRESS.json'
    raw=(canonical(dict(stage=stage,counters=cost,counters_are_confirmed_at_this_checkpoint=True))+'\n').encode()
    with temporary.open('wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    os.replace(temporary,target)
    syncdir(out)

def public_region(region):
    if region['kind']=='endpoint':return region
    if region['kind']=='event_point':return {k:region[k] for k in ('kind','event_index','exact_first_index_nonterminal_tie')}
    def endpoint(r):return {k:v for k,v in r.items() if k!='symbolic_expression'}
    return dict(kind=region['kind'],left=endpoint(region['left']),right=endpoint(region['right']),
        nonempty_open_interval_certified=True)

class BoundedWriter:
    def __init__(self,path,cap):self.path=path;self.file=path.open('xb');self.cap=cap;self.count=0
    def write(self,raw):
        if self.count+len(raw)>self.cap:raise Unresolved('private compressed output budget')
        n=self.file.write(raw);self.count+=n;return n
    def flush(self):self.file.flush()
    def close(self):
        self.file.flush();os.fsync(self.file.fileno());self.file.close();syncdir(self.path.parent)

def run(p,source,out,cost):
    start=time.monotonic();private=out/'private';public=out/'public'
    private.mkdir();public.mkdir();syncdir(out)
    put(public/'RUN_STARTED.json',dict(protocol_sha256=sha((source/'PROTOCOL_FROZEN.json').read_bytes()),
        phase='ideal ray on exposed retained snapshot; no encoded model candidate',limits=p['limits'],
        limits_are_planned_not_observed=True))
    save_progress(out,'before_input_decode',cost)
    worlds,rows,binding=load(p,source,cost);put(public/'INPUT_BINDING.json',binding)
    save_progress(out,'input_bound',cost)
    groups,certificate=certify(rows,p['log_precision_levels'],cost,p['limits'],p['endpoint_transition_counts'])
    geometry=dict(certificate=certificate,rows=[{k:str(v) if isinstance(v,F) else v for k,v in r.items()} for r in rows])
    geometry_raw=(canonical(geometry)+'\n').encode()
    if len(geometry_raw)>p['limits']['geometry_uncompressed_bytes']:raise Unresolved('geometry extent budget')
    geom_gz=gzip.compress(geometry_raw,mtime=0)
    with (private/'GEOMETRY_CERTIFICATE.json.gz').open('xb') as f:f.write(geom_gz);f.flush();os.fsync(f.fileno())
    syncdir(private)
    put(public/'GEOMETRY_SUMMARY.json',dict(geometry_private_gzip_sha256=sha(geom_gz),
        endpoint_actions_all_certified=True,individual_events=cost['individual_events'],
        unique_events=cost['unique_events'],endpoint_level=certificate['endpoint_level'],
        ordering_level=certificate['ordering_level'],all_event_orders_proved=True,
        tie_boundaries_retained=True,threshold_evaluation='outward integer/rational log enclosure'))
    save_progress(out,'geometry_certified',cost)
    compressed=BoundedWriter(private/'ALL_STATE_DELTAS.jsonl.gz',p['limits']['private_delta_compressed_bytes'])
    cells=[];best_feasible=None;best_unconstrained=None;feasible_regions=[];diagnostic_regions=[]
    endpoints={}
    try:
        with gzip.GzipFile(fileobj=compressed,mode='wb',mtime=0) as witness:
            for index,(region,actions) in enumerate(enumerate_cells(rows,groups,p['limits']['policy_cells_and_points'])):
                if cost['policy_cells_and_points']>=p['limits']['policy_cells_and_points']:raise Unresolved('cell budget')
                reports=[];private_values=[];policy_hashes=[]
                for w in worlds:
                    chosen=actions[w['offset']:w['offset']+w['states']];policy_hashes.append(action_hash(chosen))
                    for law in LAWS:
                        context=w['groups'][law];values=evaluate(context['graph'],w['legal'],chosen,cost,p['limits'])
                        cost['world_law_DP_completed']+=1
                        if region['kind']=='endpoint':
                            wanted=context['baseline'] if region['alpha_exact']=='0' else context['endpoint']
                            if values!=wanted:raise Unresolved('retained endpoint exact value vector differs')
                            endpoints.setdefault(region['alpha_exact'],[]).append(True)
                        delta,report=contrast(values,context['baseline'])
                        report.update(world_id=w['world_id'],law=law,root_value_exact=str(values[0]),
                            delta_vector_sha256=digest(list(map(str,delta))))
                        reports.append(report);private_values.append(dict(world_id=w['world_id'],law=law,delta_exact=list(map(str,delta))))
                feasible,mean=objective(reports)
                if best_unconstrained is None or mean>best_unconstrained:best_unconstrained=mean;diagnostic_regions=[index]
                elif mean==best_unconstrained:diagnostic_regions.append(index)
                if feasible:
                    if best_feasible is None or mean>best_feasible:best_feasible=mean;feasible_regions=[index]
                    elif mean==best_feasible:feasible_regions.append(index)
                record=dict(index=index,region=public_region(region),world_policy_word_sha256=policy_hashes,
                    groups=reports,all_state_nondrop_all_four_groups=feasible,equal_four_root_mean_delta_exact=str(mean))
                witness.write((canonical(dict(index=index,region=region,actions=list(actions),groups=private_values))+'\n').encode())
                cells.append(record);cost['policy_cells_and_points']+=1
                save_progress(out,'cell_complete_'+str(index),cost)
    finally:compressed.close()
    expected_count=2*len(groups)+3
    if (len(cells)!=expected_count or cost['world_law_DP_completed']!=4*expected_count
            or cost['world_law_DP_passes']!=cost['world_law_DP_completed']
            or endpoints!={'0':[True]*4,'1':[True]*4} or best_feasible is None or best_feasible<0):
        raise Unresolved('complete finite population or retained endpoint anchors')
    for item in p['inputs'].values():bound(item['path'],item)
    cells_identity=put(public/'ALL_CELLS.json',cells)
    witness_raw=(private/'ALL_STATE_DELTAS.jsonl.gz').read_bytes()
    result=dict(schema='fixed-Q26-ideal-B-affine-policy-cells-v1',status='complete_ideal_ray_enumeration',
        protocol_sha256=sha((source/'PROTOCOL_FROZEN.json').read_bytes()),
        ideal_endpoint_actions_and_exact_values_match_retained_machine_endpoints=True,
        primary_feasibility='every state nonnegative delta versus Q26 in all four fixed world-law groups',
        objective='equal arithmetic mean of four exact normalized fixed-law root deltas',
        feasible_optimum=dict(mean_delta_exact=str(best_feasible),all_tied_region_indices=feasible_regions),
        unconstrained_diagnostic_optimum=dict(mean_delta_exact=str(best_unconstrained),all_tied_region_indices=diagnostic_regions,
            accepted=False,purpose='diagnose value forgone by all-state retention constraint'),
        all_cells_and_boundaries_retained=True,all_cells_identity=cells_identity,
        private_geometry_identity=dict(bytes=len(geom_gz),sha256=sha(geom_gz)),
        private_state_delta_identity=dict(bytes=len(witness_raw),sha256=sha(witness_raw)),
        counters=cost,limits=p['limits'],all_fixed_input_files_unchanged=True,
        model_parameter_candidate_encoded=False,scalar_alpha_selected=False,
        production_adoption=False,new_holdout=False,generalization_claim=False,
        original_WSP28_or_WSP29_pass_claim=False,global_NDU_optimality_claim=False,
        finite_machine_ray_optimality_claim=False,clip_nonactivation_certified=True,
        value_scope='Fraction Bellman on frozen normalized finite point laws; no raw or binary64 DP claim',
        exploration_scope='adaptive restricted analysis after observing both endpoint policies and their PDI',
        wall_seconds=time.monotonic()-start)
    put(public/'RESULTS.json',result);save_progress(out,'complete',cost)
    put(public/'COMPLETE.json',dict(status=result['status'],results_sha256=sha((public/'RESULTS.json').read_bytes())))
    return 0

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();source=Path(__file__).resolve().parent;out=args.output
    cost={k:0 for k in ZERO_WORK+('cached_arrays_materialized','affine_scalar_products','log_series_terms',
        'endpoint_classifications','individual_events','unique_events','policy_cells_and_points',
        'world_law_DP_passes','world_law_DP_completed','DP_state_backups','DP_edge_terms')}
    try:
        p=json.loads((source/'PROTOCOL_FROZEN.json').read_bytes())
        if p['qualification']['status']!='passed':raise ValueError('pure qualification must precede real-data analysis')
        for name,spec in p['source_files'].items():
            if Path(name).name!=name:raise ValueError('source basename')
            bound(source/name,spec)
        if not out.is_dir() or out.is_symlink():raise ValueError('exclusive launcher claim required')
        return run(p,source,out,cost)
    except BaseException as error:
        failure=dict(status='UNRESOLVED' if isinstance(error,Unresolved) else 'FAILED_INPUT_OR_IMPLEMENTATION',
            error_type=type(error).__name__,message=str(error),traceback=traceback.format_exc(),
            counters=cost,no_precision_budget_or_population_expansion=True,
            partial_outputs_are_not_completed_enumeration=True)
        put(out/'FAILURE.json',failure);save_progress(out,'failure',cost)
        print(canonical({k:failure[k] for k in ('status','error_type','message','counters')}),flush=True)
        return 2

if __name__=='__main__':raise SystemExit(main())
