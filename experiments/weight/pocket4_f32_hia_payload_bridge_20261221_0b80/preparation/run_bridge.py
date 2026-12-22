"""Native HIA payload -> actual immutable MCP F32 patches -> two independent restores."""
import fcntl,hashlib,json,os,resource,stat,time,traceback
from pathlib import Path
from common import (EVENT,BASE,ROOT,CONFIG,STATE,NAME,ENTRY,need,sha,loads,encoded,read_regular,
    pin,checked_file,Writer,parse_adapter,replace_word,mcp_edit,retained_refusal)
from native_stage import NativeStage
from mcp_bounded import Mcp
from qualification import verify as verify_qualification

def cpu_total():
    a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
    return {'self_cpu_seconds':a.ru_utime+a.ru_stime,'waited_child_cpu_seconds':b.ru_utime+b.ru_stime,
        'total_accounted_cpu_seconds':a.ru_utime+a.ru_stime+b.ru_utime+b.ru_stime,
        'self_max_rss_kib':a.ru_maxrss,'waited_children_peak_rss_kib':b.ru_maxrss}

def open_binary(info):
    fd=os.open(info['executable'],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==info['bytes'],'runtime file identity')
        h=hashlib.sha256();count=0
        while True:
            raw=os.read(fd,65536)
            if not raw:break
            count+=len(raw);need(count<=info['bytes'],'runtime grew');h.update(raw)
        after=os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'runtime changed while hashing')
        need(h.hexdigest()==info['sha256'],'runtime hash');os.lseek(fd,0,os.SEEK_SET);return fd
    except BaseException:os.close(fd);raise

def main(protocol,protocol_sha,launch_wall_origin,authority):
    outdir=ROOT/'output';outdir.mkdir(mode=0o700);w=Writer(outdir);inputs=ROOT/'inputs'
    result={'schema':'hepta.wsp.live-v8-f32-payload-bridge-result.v1','event':EVENT,'protocol_sha256':protocol_sha,
        'epoch':protocol['epoch'],'passed':False,'quality_qualified':False,'production_adoption':False,
        'new_model_forward':0,'new_Actor':0,'new_DP':0,'new_fit':0,'new_HIA_verify':0,'new_HIA_emit':0,'new_HIA_evaluate':0,
        'whole_transaction_hia_native':False,'runtime_server_quality_enforcement':False,
        'READ49_F64_bridge_success_claimed':False,'native_replacement_serialization_host_owned':True}
    parent=candidate=lineage=None;old=target=None;head=None;head_path=outdir/'HEAD.json'
    server=native=None;binary_fd=lock_fd=None;forward_patch=None;inverse_patch=None;formal_restored=None
    restore_attempted=False;confirmed_runtime_files={};journal_seq=0;prepared_heads={};notification_attempts=0
    def journal(kind,**fields):
        nonlocal journal_seq
        journal_seq+=1
        w.append('JOURNAL.jsonl',encoded({'sequence':journal_seq,'kind':kind,'epoch':protocol['epoch'],**fields}))
    def call(tool,args,filename,confirmed=None):
        journal('mcp_intent',tool=tool,arguments=args)
        reply=server.call(tool,args)
        if confirmed is not None:confirmed(reply)
        w.obj(filename,reply);return reply
    def artifact(receipt,expected):
        need(receipt['schema']=='hepta.weight.native-artifact-receipt.v1','native artifact receipt')
        for key in ('artifact_path','manifest_path'):
            path=Path(receipt[key]);need(path.resolve()==path,'artifact symlink')
            path.relative_to(STATE)
            raw=read_regular(path,65536);confirmed_runtime_files[str(path)]=pin(raw)
        raw=read_regular(receipt['artifact_path'],65536)
        need(raw==expected and receipt['sha256']==sha(expected) and receipt['byte_length']==len(expected),'complete native artifact bytes')
        need(receipt['source_modified'] is False and receipt['production_eligible'] is False and receipt['behavior_evaluated'] is False,'native mechanism-only receipt')
        return raw
    def inspect_word(path,raw,label):
        _,offset,word=parse_adapter(raw)
        ins=call('rea_inspect_model',{'path':str(path),'collection':'tensors','hash':'full','offset':0,'limit':64},label+'_INSPECT.json')
        need(ins['source']['full_sha256']==sha(raw) and ins['source']['size_bytes']==len(raw),'MCP full model identity')
        rows=[x for x in ins['result']['rows'] if x['name']==NAME]
        need(len(rows)==1,'exact tensor name')
        row=rows[0]
        need(row['dtype']=='F32' and row['shape']==['1','1'] and row['elements']=='1' and row['byte_length']==4,'MCP tensor descriptor')
        response=call('rea_read_model',{'path':str(path),'expected_version':ins['source']['observed_version'],
            'expected_header_sha256':ins['source']['header_sha256'],'expected_full_sha256':sha(raw),
            'tensor_name':NAME,'offset':0,'length':4},label+'_WORD_READ.json')
        need(response['result']['bytes_hex']==word.hex() and response['result']['sha256']==sha(word),'MCP exact word read')
        return ins,word
    def slot(generation,raw,receipt_sha,previous):
        return {'schema':'hepta.wsp.isolated-slot-head.v1','event':EVENT,'epoch':protocol['epoch'],'generation':generation,
            'artifact':'generation-'+str(generation)+'.safetensors',**pin(raw),
            'transaction_parent_sha256':sha(parent),'candidate_sha256':sha(candidate),
            'native_core_sha256':protocol['native_core_sha256'],'native_artifact_sha256':protocol['native_kernel']['sha256'],
            'native_receipt_sha256':receipt_sha,'predecessor_head_sha256':previous}
    def advance(number,raw,receipt_sha):
        nonlocal head
        need(head is not None and number==head['generation']+1,'generation ordering')
        before=read_regular(head_path,65536);need(loads(before)==head,'HEAD metadata CAS')
        current=read_regular(outdir/head['artifact'],65536)
        need(current==(parent if number==1 else candidate),'parameter content CAS')
        update=slot(number,raw,receipt_sha,sha(before));prepared_heads[number]=update;w.put(update['artifact'],raw)
        temporary='HEAD-'+str(number)+'.pending';w.obj(temporary,update)
        need(read_regular(head_path,65536)==before,'HEAD changed before atomic replace')
        os.replace(outdir/temporary,head_path);head=update;w.fsync_root()
        need(loads(read_regular(head_path,65536))==update,'HEAD full readback')
        journal('slot_transition',generation=number,sha256=sha(raw),head_sha256=sha(encoded(head)))
    def retain_forward(reply):
        nonlocal forward_patch
        forward_patch=reply
    def retain_inverse(reply):
        nonlocal inverse_patch
        inverse_patch=reply
    try:
        need(ROOT.resolve()==ROOT and BASE.resolve()==BASE and STATE.resolve()==STATE,'fixed regular roots')
        need(protocol['event']==EVENT and protocol['root']==str(ROOT) and protocol['state_root']==str(STATE),'event root binding')
        need(protocol['runtime']['source_commit_attested'] is False,'do not invent binary build attestation')
        for item in protocol['inputs']:checked_file(ROOT/item['path'],item)
        cfg_raw=checked_file(CONFIG,protocol['runtime_config']);cfg=loads(cfg_raw)
        need(cfg['controller_workspace_roots']==[str(BASE)] and cfg['state_dir']==str(STATE) and cfg['weight_workers']=={},'unchanged original policy')
        qualified=verify_qualification(inputs,protocol);w.obj('QUALIFICATION_BINDING.json',qualified)
        parent=read_regular(inputs/'CHILD.safetensors',9988);lineage=read_regular(inputs/'LINEAGE_PARENT.safetensors',9572)
        need(pin(parent)==protocol['transaction_parent'] and pin(lineage)==protocol['lineage_parent'],'frozen real inputs')
        ph,offset,old=parse_adapter(parent);lh,lineage_offset,target=parse_adapter(lineage)
        need(offset==9984 and old.hex()=='5107e93b' and target.hex()=='f75d813a','frozen actual selected word')
        need(len([x for x in ph if x!='__metadata__'])==6 and len([x for x in lh if x!='__metadata__'])==4,'actual tensor counts')
        candidate=replace_word(parent,target);need(pin(candidate)==protocol['candidate'],'candidate full-file identity')
        refusal,refusal_pin=retained_refusal(inputs,parent,candidate)
        w.put('generation-0.safetensors',parent);head=slot(0,parent,None,None);w.obj('HEAD.json',head)
        lock_fd=os.open(ROOT/'SLOT_WRITER.lock',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        journal('prepared',transaction_parent=pin(parent),lineage_parent=pin(lineage),candidate=pin(candidate),generation=0)
        binary_fd=open_binary(protocol['runtime'])
        server=Mcp(binary_fd,outdir,CONFIG,w)
        server.request('initialize',{'protocolVersion':'2026-07-28','capabilities':{},'clientInfo':{'name':EVENT,'version':'1'}})
        notification_attempts+=1
        server.send({'jsonrpc':'2.0','method':'notifications/initialized','params':{}})
        listed=server.request('tools/list',{});wanted=loads(read_regular(inputs/'EXPECTED_TOOL_CONTRACTS.json',32768))
        names={x['name'] for x in wanted};actual=[x for x in listed['tools'] if x['name'] in names]
        need({x['name']:x for x in actual}=={x['name']:x for x in wanted},'actual formal tool contracts changed')
        w.obj('ACTUAL_TOOL_CONTRACTS.json',actual)
        parent_ins,observed=inspect_word(outdir/'generation-0.safetensors',parent,'PARENT')
        _,target_observed=inspect_word(inputs/'LINEAGE_PARENT.safetensors',lineage,'LINEAGE_PARENT')
        need(observed==old and target_observed==target,'actual source words')
        opened=call('rea_model_session_open',{'path':str(outdir/'generation-0.safetensors'),'expected_sha256':sha(parent)},'SESSION_OPEN.json')
        sid=opened['session_id']
        need(opened['snapshot_sha256']==sha(parent) and opened['byte_length']==9988 and opened['tensor_count']==6,'native immutable snapshot identity')
        need(opened['snapshot'] is True and opened['source_modified'] is False,'snapshot semantics')
        query=call('rea_model_session_query',{'session_id':sid,'collection':'tensors','offset':0,'limit':64},'SESSION_QUERY.json')
        need(query['snapshot_sha256']==sha(parent) and query['result']['rows']==parent_ins['result']['rows'],'retained directory identity')
        need(query['directory_parse_count']==0 and query['snapshot_payload_bytes_read']==0,'retained directory contract')
        snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':9988},'SESSION_BEFORE.json')
        need(bytes.fromhex(snap['bytes_hex'])==parent and snap['sha256']==sha(parent),'immutable full snapshot before patch')
        native=NativeStage(inputs/'stage.so',protocol['native_kernel'],authority,w)
        forward_word,forward_record=native.call(old,observed,target_observed,'forward')
        need(forward_word==target,'native return differs from frozen lineage word')
        forward_request={'path':str(outdir/'generation-0.safetensors'),'expected_sha256':sha(parent),'tensor_name':NAME,'edits':mcp_edit(old,forward_word)}
        w.obj('PATCH_FORWARD_BINDING.json',{'epoch':protocol['epoch'],'generation':0,'parent_sha256':sha(parent),'candidate_sha256':sha(candidate),
            'replacement_source':'NATIVE_forward_OUTPUT.f32le','native_output':pin(forward_word),'request':forward_request})
        forward_patch=call('weight_artifact_patch',forward_request,'PATCH_FORWARD.json',retain_forward)
        need(forward_patch['source_sha256']==sha(parent),'formal forward source CAS')
        actual_candidate=artifact(forward_patch,replace_word(parent,forward_word));need(actual_candidate==candidate,'native payload complete candidate')
        w.put('MCP_CANDIDATE.safetensors',actual_candidate)
        _,candidate_word=inspect_word(outdir/'MCP_CANDIDATE.safetensors',actual_candidate,'CANDIDATE')
        snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':9988},'SESSION_AFTER.json')
        need(bytes.fromhex(snap['bytes_hex'])==parent and snap['sha256']==sha(parent),'snapshot source changed')
        # Both actual native calls run while the isolated active slot is generation 0.
        inverse_word,inverse_record=native.call(forward_word,candidate_word,old,'inverse')
        need(inverse_word==old,'native inverse return differs from original word')
        inverse_request={'path':str(outdir/'MCP_CANDIDATE.safetensors'),'expected_sha256':sha(candidate),'tensor_name':NAME,'edits':mcp_edit(candidate_word,inverse_word)}
        w.obj('PATCH_INVERSE_BINDING.json',{'epoch':protocol['epoch'],'generation':0,'parent_sha256':sha(parent),'candidate_sha256':sha(candidate),
            'replacement_source':'NATIVE_inverse_OUTPUT.f32le','native_output':pin(inverse_word),'request':inverse_request})
        inverse_patch=call('weight_artifact_patch',inverse_request,'PATCH_INVERSE.json',retain_inverse)
        need(inverse_patch['source_sha256']==sha(candidate),'formal inverse source CAS')
        inverse_bytes=artifact(inverse_patch,replace_word(actual_candidate,inverse_word));need(inverse_bytes==parent,'HIA to MCP inverse full-file equality')
        w.put('MCP_NATIVE_INVERSE.safetensors',inverse_bytes)
        advance(1,actual_candidate,sha(read_regular(outdir/'NATIVE_forward_RECEIPT.json',16384)))
        decision={'schema':'hepta.wsp.bound-mechanism-refusal.v1','epoch':protocol['epoch'],'generation':1,'event':EVENT,
            'transaction_parent_sha256':sha(parent),'candidate_sha256':sha(candidate),'lineage_parent_sha256':sha(lineage),
            'source_head_sha256':sha(encoded(head)),'retained_refusal':refusal_pin,'reasons':refusal['reasons'],
            'quality_qualified':False,'eligible_for_adoption':False,'NDU_priced':False,'runtime_server_interprets_quality':False,
            'no_old_E6_quality_relabelled_as_Pocket4':True,'new_model_forward':0,'new_DP':0}
        w.obj('BOUND_QUALITY_REJECTION.json',decision);journal('reject',decision_sha256=sha(encoded(decision)),generation=1)
        restore_attempted=True
        restored=call('weight_artifact_restore',{'artifact_id':forward_patch['artifact_id']},'OFFICIAL_RESTORE.json')
        formal_restored=artifact(restored,parent)
        need(formal_restored==inverse_bytes==parent,'official restore and actual HIA inverse differ')
        w.put('MCP_OFFICIAL_RESTORED.safetensors',formal_restored)
        advance(2,formal_restored,sha(read_regular(outdir/'NATIVE_inverse_RECEIPT.json',16384)))
        need(read_regular(CONFIG,8192)==cfg_raw,'runtime configuration changed')
        for item in protocol['inputs']:checked_file(ROOT/item['path'],item)
        for item in protocol['sources']:checked_file(ROOT/item['path'],item)
        need(read_regular(outdir/'generation-0.safetensors',65536)==parent,'original isolated parent modified')
        artifact(forward_patch,candidate);artifact(inverse_patch,parent)
        need(server.counts=={'rea_inspect_model':3,'rea_read_model':3,'rea_model_session_open':1,
            'rea_model_session_query':1,'rea_model_session_read':2,'weight_artifact_patch':2,'weight_artifact_restore':1},'13 exact MCP tool attempts')
        result.update(passed=True,transaction_parent=pin(parent),candidate=pin(candidate),lineage_parent=pin(lineage),selected_tensor=NAME,
            tensor_index=0,file_offset=offset,lineage_file_offset=lineage_offset,changed_words=1,changed_bytes=sum(a!=b for a,b in zip(parent,candidate)),
            hia_output_is_only_forward_and_inverse_replacement_source=True,actual_hia_calls=2,actual_mcp_tool_calls=13,
            actual_forward_patch=forward_patch['artifact_id'],actual_inverse_patch=inverse_patch['artifact_id'],actual_official_restore=restored['artifact_id'],
            complete_9988_byte_inverse_and_restore_equal=True,source_inputs_unchanged=True,immutable_session_preserved=True,
            restored_generation=2,quality_rejected=True,session_id=sid,formal_tools_same_authenticated_owner_and_policy=True)
    except BaseException as ex:
        result['passed']=False;result['failure']={'type':type(ex).__name__,'message':str(ex),'traceback':traceback.format_exc()}
    finally:
        if head is not None:
            try:
                actual_head=loads(read_regular(head_path,65536))
                need(actual_head==head or actual_head==prepared_heads.get(actual_head.get('generation')),'unrecognized HEAD transition')
                need(read_regular(outdir/actual_head['artifact'],65536)==(candidate if actual_head['generation']==1 else parent),'observed HEAD parameter identity')
                head=actual_head
            except BaseException as ex:
                result['passed']=False;result['head_reconciliation_error']={'type':type(ex).__name__,'message':str(ex)}
        if not result['passed'] and server is not None and forward_patch is not None and not restore_attempted:
            try:
                ident=forward_patch['artifact_id'];need(type(ident) is str and 0<len(ident)<=256,'confirmed forward artifact')
                restore_attempted=True
                r=call('weight_artifact_restore',{'artifact_id':ident},'FAILURE_OFFICIAL_RESTORE.json')
                formal_restored=artifact(r,parent);result['confirmed_failure_restore']=True
            except BaseException as ex:result['failure_restore_error']={'type':type(ex).__name__,'message':str(ex)}
        if head is not None and head['generation']==1:
            try:
                before=read_regular(head_path,65536);need(loads(before)==head,'emergency HEAD CAS')
                need(read_regular(outdir/'generation-0.safetensors',65536)==parent,'original immutable parent for fallback')
                update=slot(2,parent,None,sha(before));update['artifact']='generation-0.safetensors'
                update['recovery_kind']='host_select_unchanged_original_parent';prepared_heads[2]=update
                w.obj('HEAD-EMERGENCY.pending',update)
                need(read_regular(head_path,65536)==before,'emergency HEAD changed')
                os.replace(outdir/'HEAD-EMERGENCY.pending',head_path);head=update;w.fsync_root()
                need(loads(read_regular(head_path,65536))==head,'emergency HEAD readback')
                result['emergency_host_parent_recovery']=True;result['passed']=False
            except BaseException as ex:result['unresolved_slot_recovery']={'type':type(ex).__name__,'message':str(ex)}
        if server is not None:
            result['tool_attempts']=server.counts
            result['jsonrpc_request_attempts_including_initialize_and_tools_list']=server.sequence
            result['initialized_notifications_attempted']=notification_attempts
            try:
                result['server_close']=server.close()
                need(result['server_close']['exit_code']==0 and result['server_close']['forced_close'] is None and not result['server_close']['trailing_partial_line'],'MCP close not clean')
                need(not result['server_close']['request_unknown_observed'],'MCP UNKNOWN retained without replay')
            except BaseException as ex:result['passed']=False;result['server_close_error']={'type':type(ex).__name__,'message':str(ex)}
        if native is not None:
            result['native_attempts']=native.calls
            try:native.close()
            except BaseException as ex:result['passed']=False;result['native_close_error']=str(ex)
        for fd in (binary_fd,lock_fd):
            if fd is not None:
                try:os.close(fd)
                except OSError as ex:result['passed']=False;result['descriptor_close_error']=str(ex)
        if head is not None:
            try:
                final_head=loads(read_regular(head_path,65536));need(final_head==head,'final HEAD identity')
                final=read_regular(outdir/head['artifact'],65536);need(final==parent,'selected parameter file not original parent')
                if result['passed']:need(head['generation']==2,'success generation')
                result['final_head']=final_head;result['final_parameter_sha256']=sha(final)
            except BaseException as ex:result['passed']=False;result['final_slot_error']=str(ex)
        result['confirmed_runtime_files']=confirmed_runtime_files
        result['resource_snapshot_before_result']=cpu_total();result['wall_seconds_before_result']=time.monotonic()-launch_wall_origin
        w.obj('RESULT.json',result)
        paths=[]
        for directory,dirs,names in os.walk(outdir,followlinks=False):
            need(len(Path(directory).relative_to(outdir).parts)<=2,'output depth cap')
            for name in names:
                path=Path(directory)/name;paths.append(path);need(len(paths)<=128,'output file cap')
        outputs=[{'name':str(path.relative_to(outdir)),**pin(read_regular(path,2*1024*1024))} for path in sorted(paths)]
        w.obj('OUTPUT_MANIFEST.json',outputs);w.fsync_root()
        final_cost=cpu_total();wall=time.monotonic()-launch_wall_origin
        py_physical=sum(item['bytes'] for item in outputs)+len(read_regular(outdir/'OUTPUT_MANIFEST.json',2*1024*1024))
        runtime_bytes=sum(x['bytes'] for x in confirmed_runtime_files.values())
        resource_pass=final_cost['total_accounted_cpu_seconds']<=24 and wall<60 and py_physical+runtime_bytes<=8*1024*1024
        terminal={'event':EVENT,'completed':bool(result['passed'] and resource_pass),'resource_pass':resource_pass,
            'post_artifact_fsync':True,**final_cost,'wall_seconds':wall,'python_output_bytes':py_physical,
            'confirmed_runtime_artifact_bytes':runtime_bytes,'shared_native_snapshot_and_audit_storage_not_in_this_sum':True,
            'output_manifest':pin(read_regular(outdir/'OUTPUT_MANIFEST.json',2*1024*1024)),
            'new_model_forward':0,'new_DP':0,'new_fit':0}
        print(json.dumps(terminal,sort_keys=True),flush=True)
        need(cpu_total()['total_accounted_cpu_seconds']<=24 and time.monotonic()-launch_wall_origin<60,'post-flush resource acceptance')
    return 0 if result['passed'] and resource_pass else 1
