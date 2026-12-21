"""One released CPU pass over authenticated original R2 ROWs; no decoding."""
import importlib.metadata,importlib.util,json,os,signal,sys,threading,time,traceback
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent))
from grader_io import check_manifest,check_pin,cpu_only,js,limits,read,runtime_check,sha,tree_size,write_json
from exact_author import load
from qualify_once import loaded_identity
from evidence_io import Reader,original_row
from evidence_adapter import inspect_all
from fixed_summary import summarize,INDICES
def need(v,m):
    if not v:raise RuntimeError(m)
def append_synced(f,value):
    f.write((json.dumps(value,ensure_ascii=False,sort_keys=True,allow_nan=False)+'\n').encode())
    f.flush();os.fsync(f.fileno())
def restored_target(p):
    m=js(p['original_installed_manifest_pin']);old=Path(m['target']);new=Path(p['private_target'])
    need(m['status']=='INSTALLED_PRIVATE_TARGET_ONLY','ORIGINAL_INSTALL_STATUS');expected={}
    for row in m['files']:
        rel=Path(row['path']).relative_to(old)
        need('..' not in rel.parts and str(rel) not in expected,'TARGET_PATH');expected[str(rel)]=row
    need({str(f.relative_to(new)) for f in new.rglob('*') if f.is_file()}==set(expected),'TARGET_FILESET')
    need(not any(f.is_symlink() for f in new.rglob('*')),'TARGET_SYMLINK')
    for rel,row in expected.items():check_pin(dict(row,path=str(new/rel)))
    return {'original_manifest_sha256':p['original_installed_manifest_pin']['sha256'],'restored_files':len(expected),'package_installations_in_this_event':0,'path_remapping_only':True}
def main():
    raw=read(sys.argv[1],1<<20);need(sha(raw)==sys.argv[2],'PROTOCOL_SHA');p=json.loads(raw)
    need(p['status']=='APPROVED_ONCE' and p['stage']=='grade_saved_cells','ROOT_RELEASE_REQUIRED')
    claim=json.loads(read(p['claim']))
    need(os.getppid()>1 and claim['pid']==os.getppid() and claim['event_key']==p['event_key'] and claim['protocol_sha256']==sys.argv[2] and claim['status']=='CLAIMED_BEFORE_CHILD','LIVE_RELEASED_OWNER')
    out,b=Path(p['output']),p['budget'];limits(dict(b,cpu_seconds=b['worker_cpu_seconds']))
    start,cpu=time.monotonic(),time.process_time()
    r={'status':'FAILED','event_key':p['event_key'],'protocol_sha256':sys.argv[2],
       'slots_seen':0,'rows_attempted':0,'rows_graded':0,'extract_invocations':0,
       'primary_invocations':0,'lenient_predicate_invocations':0,'underlying_verify_invocations':None,
       'primary_returns_completed':0,'lenient_returns_completed':0,'lenient_errors':0,
       'underlying_count_scope':'Original bodies/decorators are not instrumented.',
       'model_calls':0,'generation_calls':0,'tokenizer_decode_calls':0,'fixture_reruns':0,'package_installs':0,'network_calls':0}
    try:
        r['source_before']=check_manifest(p['source_manifest_pin']);r['inputs_before']=check_manifest(p['input_manifest_pin'])
        r['runtime_before']=runtime_check(p['python_profile_pin']);r['cpu_before']=cpu_only();r['target_before']=restored_target(p)
        fixture=js(p['original_fixture_result_pin'])
        need(fixture['status']=='FIXTURE_QUALIFICATION_COMPLETE' and fixture['fixture_passed']==24 and fixture['fixture_failed']==0 and fixture['fixture_rows_completed']==24,'ORIGINAL_24_FIXTURE_RECEIPT')
        reader=Reader(js(p['input_manifest_pin']));slots,cells,counters=inspect_all(reader,p)
        write_json(out/'AUTHENTICATED_AVAILABILITY.private.json',{'slots':slots,'cells':cells,'counters':counters})
        r['evidence_adapter_counters']=counters
        gold_rows=js(p['gold_pin']);need(type(gold_rows) is list and [x['index'] for x in gold_rows]==list(INDICES),'EIGHT_GOLD_INDICES')
        common=reader.json(p['common_pin'],262144);questions=common['protocol_template']['questions']
        need([x['index'] for x in questions]==list(INDICES),'QUESTION_ORDER')
        for question,gold in zip(questions,gold_rows):
            need(question['question_sha256']==sha(question['question'].encode())==gold['question_sha256'],'GOLD_QUESTION_IDENTITY')
            need(type(gold['answer']) is str,'ORIGINAL_GOLD_STRING')
        gold={x['index']:x['answer'] for x in gold_rows}
        need(threading.current_thread() is threading.main_thread() and signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0),'NO_OWNER_ALARM_IN_GRADER')
        need(not any(importlib.util.find_spec(n) is not None for n in ('math_verify','latex2sympy2_extended','antlr4','gmpy2','flint')),'NO_UNDECLARED_DEPENDENCIES')
        before_path=list(sys.path);q,evaluator,projection=load(p);write_json(out/'AUTHOR_PROJECTION.json',projection);q.mv()
        need(sys.path[:len(before_path)]==before_path and sys.path[len(before_path):]==[p['private_target']],'ORIGINAL_APPEND_ONLY_TARGET')
        need(q._timeouts()==5,'ORIGINAL_FIVE_SECOND_TIMEOUT')
        versions={n:importlib.metadata.version(n) for n in p['expected_versions']}
        need(versions==p['expected_versions'],'FIVE_DEPENDENCY_VERSIONS');r['versions']=versions
        for n in ('math_verify','latex2sympy2_extended','antlr4'):
            need(Path(sys.modules[n].__file__).resolve().is_relative_to(Path(p['private_target']).resolve()),'PRIVATE_ORIGIN')
        for n in ('sympy','mpmath'):
            need(str(Path(sys.modules[n].__file__).resolve().parent)==p['existing_package_roots'][n],'EXISTING_ORIGIN')
        r['loaded_before_pin']=write_json(out/'LOADED_BEFORE.private.json',loaded_identity(b['loaded_hash_bytes']))
        returned=[]
        with (out/'SCORES_RETURNED.jsonl').open('xb') as f, (out/'PRIMARY_RETURNED.jsonl').open('xb') as primary_journal:
            for slot in slots:
                r['slots_seen']+=1;record=dict(slot);locator=slot['response_locator']
                if locator is not None:
                    # Any changed original ROW identity is fatal before grading this row.
                    row=original_row(reader,locator)
                    r['rows_attempted']+=1
                    try:
                        r['extract_invocations']+=1;pred,boxes=q.extract(row['text'])
                        r['primary_invocations']+=1;good=q.is_correct(pred,gold[slot['question_index']])
                    except (MemoryError,TimeoutError,OSError):
                        raise
                    except Exception as exc:
                        record.update(status='PRIMARY_GRADING_ERROR_UNSCORED',error_type=type(exc).__name__,error=str(exc),traceback=traceback.format_exc())
                    else:
                        record.update(status='GRADED',pred=pred,boxes=boxes,correct=bool(good),lenient_correct=None,lenient_status='NOT_STARTED',finish_reason=row['finish_reason'],cut=row['finish_reason']=='length',no_answer_finished=pred is None and row['finish_reason']!='length',original_text_retained_at=locator)
                        r['rows_graded']+=1;r['primary_returns_completed']+=1
                        # Save the completed primary result before the optional secondary call.
                        append_synced(primary_journal,{'stage':'PRIMARY_RETURNED_BEFORE_LENIENT','record':record})
                        try:
                            r['lenient_predicate_invocations']+=1
                            loose=evaluator.lenient_correct(row['text'],pred,good,gold[slot['question_index']])
                        except (MemoryError,TimeoutError,OSError):
                            raise
                        except Exception as exc:
                            r['lenient_errors']+=1
                            record.update(lenient_status='SECONDARY_ERROR_UNSCORED',lenient_error={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()})
                        else:
                            record.update(lenient_correct=bool(loose),lenient_status='COMPLETE')
                            r['lenient_returns_completed']+=1
                append_synced(f,record);returned.append(record)
        r['analysis']=summarize(returned,cells);r['evidence_read_calls']=reader.calls;r['evidence_bytes_read']=reader.bytes
        r['loaded_after_pin']=write_json(out/'LOADED_AFTER.private.json',loaded_identity(b['loaded_hash_bytes']))
        r['source_after']=check_manifest(p['source_manifest_pin']);r['inputs_after']=check_manifest(p['input_manifest_pin'])
        r['runtime_after']=runtime_check(p['python_profile_pin']);r['target_after']=restored_target(p);r['cpu_after']=cpu_only()
        need(signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0),'NO_LEFTOVER_AUTHOR_ALARM')
        need(tree_size(out)<=b['output_bytes'],'OUTPUT_LIMIT')
        need(r['rows_attempted']==r['rows_graded'],'GRADING_ERRORS_PRESERVED_NO_RETRY')
        need(r['lenient_errors']==0,'SECONDARY_ERRORS_PRESERVED_PRIMARY_RESULTS_RETAINED')
        r['status']='COMPLETE_GRADING_OF_AVAILABLE_SAVED_RESPONSES';r['all_32_known']=r['rows_graded']==32
    except BaseException as exc:
        r['error']={'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc()}
    r['worker_cpu_sample_seconds']=time.process_time()-cpu;r['worker_wall_sample_seconds']=time.monotonic()-start
    r['sample_precedes_result_serialization']=True;write_json(out/'RESULT.json',r)
    return 0 if r['status']=='COMPLETE_GRADING_OF_AVAILABLE_SAVED_RESPONSES' else 1
if __name__=='__main__':raise SystemExit(main())
