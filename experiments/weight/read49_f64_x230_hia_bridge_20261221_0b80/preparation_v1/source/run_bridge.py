"""HIA-produced READ49 words -> official MCP F64 artifacts -> two independent inverses."""
import fcntl, hashlib, json, os, resource, stat, time, traceback
from pathlib import Path
from common import (EVENT,BASE,ROOT,CONFIG,STATE,ARM,need,sha,loads,encoded,read_regular,pin,
                    checked_file,Writer,words,theta_to_payload,payload_to_theta,parse_view,
                    make_view,pack_wire,desired_edits,mcp_edits_from_native,saved_rejection)
from native_stage import NativeStage
from mcp_bounded import Mcp

def cpu_total():
    a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
    return {'self_cpu_seconds':a.ru_utime+a.ru_stime,'waited_child_cpu_seconds':b.ru_utime+b.ru_stime,
            'total_accounted_cpu_seconds':a.ru_utime+a.ru_stime+b.ru_utime+b.ru_stime,
            'self_max_rss_kib':a.ru_maxrss,'waited_children_peak_rss_kib':b.ru_maxrss}

def open_pinned_binary(info):
    fd=os.open(info['executable'],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'runtime file type')
        need(st.st_size==info['bytes'],'runtime byte count')
        h=hashlib.sha256();count=0
        while True:
            b=os.read(fd,65536)
            if not b:break
            count+=len(b);need(count<=info['bytes'],'runtime grew');h.update(b)
        end=os.fstat(fd)
        need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==
             (end.st_dev,end.st_ino,end.st_size,end.st_mtime_ns,end.st_ctime_ns),'runtime changed')
        need(h.hexdigest()==info['sha256'],'runtime hash mismatch');os.lseek(fd,0,os.SEEK_SET)
        return fd
    except BaseException:os.close(fd);raise

def main(protocol,protocol_sha,launch_wall_origin,authority):
    outdir=ROOT/'output';outdir.mkdir(mode=0o700)
    w=Writer(outdir);inputs=ROOT/'inputs'
    result={'schema':'hepta.wsp.hia-read49-formal-bridge-result.v1','event':EVENT,'passed':False,
            'protocol_sha256':protocol_sha,'epoch':protocol['epoch'],
            'new_model_forward':0,'new_Actor':0,'new_DP':0,'new_fit':0,'new_HIA_verify':0,'new_HIA_emit':0,
            'production_adoption':False,'production_files_modified':False,'live_v9_export_completed':False,
            'quality_qualified':False,'whole_transaction_hia_native':False,
            'host_generation_and_quality_coordination':True,'runtime_server_quality_enforcement':False}
    native=None;server=None;binary_fd=None;lock_fd=None;patches=[];restore_attempts=set()
    parent_view=candidate_view=mid_view=None;header_prefix=None;parent_theta=candidate_theta=None
    native_forward=native_inverse=None;head=None;head_path=outdir/'HEAD.json';restored_formal=None
    confirmed_runtime_files={};journal_number=0
    def journal(kind,**kw):
        nonlocal journal_number
        journal_number+=1;w.append('JOURNAL.jsonl',encoded({'sequence':journal_number,'kind':kind,'epoch':protocol['epoch'],**kw}))
    def call(name,args,output,confirmed=None):
        journal('mcp_request_intent',tool=name,arguments=args)
        reply=server.call(name,args)
        # A confirmed immutable artifact must remain eligible for cleanup even
        # if persisting its response reaches the host output cap afterwards.
        if confirmed is not None:confirmed.append(reply)
        w.obj(output,reply);return reply
    def artifact(receipt,wanted):
        path=Path(receipt['artifact_path']);path.resolve().relative_to(STATE.resolve())
        need(path.resolve()==path,'runtime artifact symlink')
        got=read_regular(path,65536);need(got==wanted and receipt['sha256']==sha(wanted),'MCP full artifact mismatch')
        need(receipt['byte_length']==len(wanted) and receipt['source_modified'] is False,'immutable source/size receipt contract')
        need(receipt['production_eligible'] is False and receipt['behavior_evaluated'] is False,'MCP eligibility contract')
        for key in ('artifact_path','manifest_path'):
            q=Path(receipt[key]);q.resolve().relative_to(STATE.resolve())
            b=read_regular(q,65536);confirmed_runtime_files[str(q)]=pin(b)
        return got
    def inspect(path,raw,label):
        h,end,payload=parse_view(raw)
        row=call('rea_inspect_model',{'path':str(path),'collection':'tensors','hash':'full','offset':0,'limit':64},label+'_INSPECT.json')
        need(row['source']['full_sha256']==sha(raw) and row['source']['size_bytes']==len(raw) and row['result']['total']==2,'model inspection')
        for name,count,shape in [('network.w2',192,['4','48']),('network.b2',4,['4'])]:
            hits=[x for x in row['result']['rows'] if x['name']==name];need(len(hits)==1,'tensor inspection identity')
            t=hits[0];need(t['dtype']=='F64' and t['shape']==shape and t['elements']==str(count) and t['byte_length']==count*8,'tensor descriptor')
            r=call('rea_read_model',{'path':str(path),'expected_version':row['source']['observed_version'],
                  'expected_header_sha256':row['source']['header_sha256'],'expected_full_sha256':sha(raw),
                  'tensor_name':name,'offset':0,'length':count*8},label+'_'+name.replace('.','_')+'_READ.json')
            lo,hi=h[name]['data_offsets'];need(r['result']['bytes_hex']==payload[lo:hi].hex() and r['result']['sha256']==sha(payload[lo:hi]),'tensor readback')
        return row
    def slot(number,raw,native_receipt_sha,predecessor):
        return {'schema':'hepta.wsp.isolated-slot-head.v1','event':EVENT,'epoch':protocol['epoch'],
                'generation':number,'artifact':'generation-'+str(number)+'.safetensors',**pin(raw),
                'scientific_parent_sha256':sha(parent_theta),'scientific_candidate_sha256':sha(candidate_theta),
                'hia_source_sha256':protocol['native_kernel']['source_sha256'],
                'native_receipt_sha256':native_receipt_sha,'predecessor_head_sha256':predecessor}
    def advance(number,raw,native_receipt_sha):
        nonlocal head
        need(head is not None and number==head['generation']+1,'generation order')
        before=read_regular(head_path,65536);need(loads(before)==head,'host HEAD CAS mismatch')
        need(read_regular(outdir/head['artifact'],65536)==(parent_view if number==1 else candidate_view),'host parameter CAS mismatch')
        update=slot(number,raw,native_receipt_sha,sha(before));w.put(update['artifact'],raw)
        temp='HEAD-'+str(number)+'.pending';w.obj(temp,update)
        need(read_regular(head_path,65536)==before,'host HEAD changed before replace')
        os.replace(outdir/temp,head_path);w.fsync_root()
        need(loads(read_regular(head_path,65536))==update,'host HEAD readback');head=update
        journal('slot_transition',generation=number,artifact_sha256=sha(raw),head_sha256=sha(encoded(head)))
    try:
        need(ROOT.resolve()==ROOT and BASE.resolve()==BASE,'isolated root symlink')
        need(protocol['event']==EVENT and protocol['root']==str(ROOT) and protocol['state_root']==str(STATE),'event/root identity')
        for info in protocol['inputs']:checked_file(ROOT/info['path'],info)
        cfg_raw=checked_file(CONFIG,protocol['runtime_config']);cfg=loads(cfg_raw)
        need(cfg['controller_workspace_roots']==[str(BASE)] and cfg['state_dir']==str(STATE),'existing admitted roots changed')
        parent_theta=read_regular(inputs/'PARENT_THETA49.f64le',1568)
        candidate_theta=read_regular(inputs/'CANDIDATE_THETA49.f64le',1568)
        edits=desired_edits(parent_theta,candidate_theta)
        reject=saved_rejection(inputs,parent_theta,candidate_theta)
        header_prefix=read_regular(inputs/'IMMUTABLE_HEADER.bin',8192)
        parent_view=make_view(header_prefix,parent_theta);candidate_view=make_view(header_prefix,candidate_theta)
        need(pin(parent_view)==protocol['parent_view'] and pin(candidate_view)==protocol['candidate_view'],'derived view identity')
        need(pin(parent_theta)==protocol['parent_theta'] and pin(candidate_theta)==protocol['candidate_theta'],'scientific parameter identity')
        w.put('generation-0.safetensors',parent_view);head=slot(0,parent_view,None,None);w.obj('HEAD.json',head)
        lock_fd=os.open(ROOT/'SLOT_WRITER.lock',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        fcntl.flock(lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        journal('prepared',parent=pin(parent_theta),candidate=pin(candidate_theta),generation=0)
        result.update(parent_theta=pin(parent_theta),candidate_theta=pin(candidate_theta),parent_view=pin(parent_view),candidate_view=pin(candidate_view))
        binary_fd=open_pinned_binary(protocol['runtime'])
        server=Mcp(binary_fd,outdir,CONFIG,w)
        server.request('initialize',{'protocolVersion':'2026-07-28','capabilities':{},'clientInfo':{'name':EVENT,'version':'1'}})
        server.send({'jsonrpc':'2.0','method':'notifications/initialized','params':{}})
        listed=server.request('tools/list',{})
        expected_tools=loads(read_regular(inputs/'EXPECTED_TOOL_CONTRACTS.json'))
        names={x['name'] for x in expected_tools};actual=[x for x in listed['tools'] if x['name'] in names]
        need({x['name']:x for x in actual}=={x['name']:x for x in expected_tools},'official tool contract changed')
        w.obj('ACTUAL_TOOL_CONTRACTS.json',actual)
        parent_ins=inspect(outdir/'generation-0.safetensors',parent_view,'PARENT')
        opened=call('rea_model_session_open',{'path':str(outdir/'generation-0.safetensors'),'expected_sha256':sha(parent_view)},'SESSION_OPEN.json')
        sid=opened['session_id'];need(opened['snapshot_sha256']==sha(parent_view) and opened['byte_length']==len(parent_view) and opened['tensor_count']==2,'snapshot identity')
        need(opened['snapshot'] is True and opened['source_modified'] is False,'snapshot semantics')
        query=call('rea_model_session_query',{'session_id':sid,'collection':'tensors','offset':0,'limit':64},'SESSION_QUERY.json')
        need(query['snapshot_sha256']==sha(parent_view) and query['result']['rows']==parent_ins['result']['rows'],'session directory identity')
        need(query['directory_parse_count']==0 and query['snapshot_payload_bytes_read']==0,'session retained directory contract')
        snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':len(parent_view)},'SESSION_BEFORE.json')
        need(bytes.fromhex(snap['bytes_hex'])==parent_view and snap['sha256']==sha(parent_view),'initial immutable snapshot')
        native=NativeStage(inputs/'stage.so',protocol['native_kernel'],authority,w)
        wire=pack_wire(words(parent_theta),words(parent_theta),edits)
        native_forward,forward_receipt=native.call(wire,'forward')
        need(native_forward==candidate_theta,'HIA stage differs from the already-evaluated candidate')
        replacements=mcp_edits_from_native(parent_theta,native_forward)
        native_view=make_view(header_prefix,native_forward)
        parent_payload=theta_to_payload(parent_theta);native_payload=theta_to_payload(native_forward)
        mid_view=header_prefix+native_payload[:1536]+parent_payload[1536:]
        need(native_view==candidate_view and pin(mid_view)==protocol['intermediate_view'],'derived native payload layout')
        expected=[parent_view,mid_view,native_view]
        for j,name in enumerate(('network.w2','network.b2')):
            path=outdir/('generation-0.safetensors' if j==0 else 'MCP_AFTER_W2.safetensors')
            need(read_regular(path,65536)==expected[j],'MCP input changed')
            req={'path':str(path),'expected_sha256':sha(expected[j]),'tensor_name':name,'edits':replacements[name]}
            w.obj('PATCH_'+str(j)+'_BINDING.json',{'event':EVENT,'epoch':protocol['epoch'],'generation':0,
                'parent_theta_sha256':sha(parent_theta),'candidate_theta_sha256':sha(candidate_theta),
                'native_output_sha256':sha(native_forward),'source_snapshot_sha256':sha(expected[j]),
                'replacement_source':'NATIVE_forward_OUTPUT.f64le','request':req})
            receipt=call('weight_artifact_patch',req,'PATCH_'+str(j)+'.json',confirmed=patches)
            got=artifact(receipt,expected[j+1]);need(receipt['source_sha256']==sha(expected[j]),'MCP source CAS receipt')
            w.put('MCP_AFTER_W2.safetensors' if j==0 else 'MCP_CANDIDATE.safetensors',got)
        inspect(outdir/'MCP_CANDIDATE.safetensors',candidate_view,'CANDIDATE')
        snap=call('rea_model_session_read',{'session_id':sid,'offset':0,'length':len(parent_view)},'SESSION_AFTER.json')
        need(bytes.fromhex(snap['bytes_hex'])==parent_view and snap['sha256']==sha(parent_view),'parent session changed')
        # Precompute the actual native inverse while the review slot is still
        # generation 0. A native abort/trap therefore cannot leave that slot at
        # the candidate. Its input is the real MCP-published candidate payload.
        observed_theta=payload_to_theta(parse_view(read_regular(outdir/'MCP_CANDIDATE.safetensors',65536))[2])
        inverse_edits=[(i,new,old) for i,old,new in edits]
        inverse_wire=pack_wire(words(observed_theta),words(native_forward),inverse_edits)
        native_inverse,inverse_receipt=native.call(inverse_wire,'inverse')
        need(native_inverse==parent_theta,'HIA inverse differs from full parent')
        journal('native_inverse_prepared',active_generation=0,source=pin(observed_theta),inverse=pin(native_inverse))
        forward_pin=sha(read_regular(outdir/'NATIVE_forward_RECEIPT.json'))
        advance(1,read_regular(outdir/'MCP_CANDIDATE.safetensors',65536),forward_pin)
        decision={'event':EVENT,'epoch':protocol['epoch'],'generation':1,'parent_theta_sha256':sha(parent_theta),
                  'candidate_theta_sha256':sha(candidate_theta),'candidate_view_sha256':sha(candidate_view),
                  'input_head_sha256':sha(encoded(head)),'quality_qualified':False,'eligible_for_adoption':False,
                  'retained_decision_sha256':sha(read_regular(inputs/'SAVED_QUALITY_REJECTION.json')),
                  'evaluation_protocol_sha256':sha(read_regular(inputs/'EVALUATION_PROTOCOL.json')),
                  'reasons':reject['reasons'],'evaluation_baseline_for_retained_mean_reason':'E6',
                  'transaction_parent':'direct_joint196','all_305_previously_exposed':True,
                  'runtime_server_interprets_quality_schema':False,'new_model_or_DP_calls':0}
        w.obj('BOUND_QUALITY_REJECTION.json',decision);journal('quality_rejected',generation=1,decision_sha256=sha(encoded(decision)))
        for j in (1,0):
            ident=patches[j]['artifact_id'];restore_attempts.add(ident)
            receipt=call('weight_artifact_restore',{'artifact_id':ident},'RESTORE_'+str(j)+'.json')
            restored=artifact(receipt,expected[j])
            w.put('MCP_RESTORED_INTERMEDIATE.safetensors' if j else 'MCP_RESTORED_PARENT.safetensors',restored)
            if j==0:restored_formal=restored
        need(restored_formal==make_view(header_prefix,native_inverse)==parent_view,'native inverse and official restore disagree')
        need(payload_to_theta(parse_view(restored_formal)[2])==native_inverse,'full 196-word inverse mismatch')
        advance(2,restored_formal,sha(read_regular(outdir/'NATIVE_inverse_RECEIPT.json')))
        need(read_regular(CONFIG,8192)==cfg_raw,'configuration mutated')
        need(read_regular(outdir/'generation-0.safetensors',65536)==parent_view,'original isolated parent changed')
        for info in protocol['inputs']:checked_file(ROOT/info['path'],info)
        for info in protocol['sources']:checked_file(ROOT/info['path'],info)
        for j,r in enumerate(patches):artifact(r,expected[j+1])
        need(server.counts=={'rea_inspect_model':2,'rea_read_model':4,'rea_model_session_open':1,
             'rea_model_session_query':1,'rea_model_session_read':2,'weight_artifact_patch':2,'weight_artifact_restore':2},'MCP exact call count')
        result.update(passed=True,hia_native_calls=2,mcp_patch_calls=2,mcp_restore_calls=2,
             changed_parameter_words=49,unchanged_parameter_words=147,full_parameter_words_checked=196,
             hia_output_is_only_replacement_source=True,full_official_restore_equals_native_inverse=True,
             final_parent_bytes_restored=True,immutable_snapshot_preserved=True,
             original_inputs_and_sources_unchanged=True,original_generation0_file_unchanged=True,
             generation_trace=[0,1,2],quality_rejected=True,session_id=sid)
    except BaseException as ex:
        result['passed']=False;result['failure']={'type':type(ex).__name__,'message':str(ex),'traceback':traceback.format_exc()}
    finally:
        if not result['passed'] and server is not None:
            for j in reversed(range(len(patches))):
                try:
                    ident=patches[j]['artifact_id']
                    need(type(ident) is str and 0<len(ident)<=256,'confirmed artifact ID invalid')
                    if ident in restore_attempts:continue
                    restore_attempts.add(ident)
                    reply=call('weight_artifact_restore',{'artifact_id':ident},'FAILURE_RESTORE_'+str(j)+'.json')
                    wanted=parent_view if j==0 else mid_view
                    got=artifact(reply,wanted)
                    if j==0:restored_formal=got
                    result.setdefault('confirmed_cleanup_restores',[]).append(ident)
                except BaseException as ex:result.setdefault('cleanup_restore_errors',[]).append({'confirmed_patch_index':j,'type':type(ex).__name__,'message':str(ex)})
        if head is not None and head['generation']==1:
            try:
                advance(2,restored_formal if restored_formal==parent_view else parent_view,None)
                result['emergency_host_parent_recovery']=True;result['passed']=False
            except BaseException as ex:result['unresolved_slot_recovery']={'type':type(ex).__name__,'message':str(ex)}
        if server is not None:
            result['tool_requests']=server.counts
            try:
                result['server_close']=server.close()
                need(result['server_close']['exit_code']==0 and result['server_close']['forced_close'] is None and not result['server_close']['trailing_partial_line'],'MCP close not clean')
                need(not result['server_close']['request_unknown_observed'],'MCP unknown retained')
            except BaseException as ex:result['passed']=False;result['server_close_error']={'type':type(ex).__name__,'message':str(ex)}
        if native is not None:
            result['actual_hia_attempts']=native.calls
            try:native.close()
            except BaseException as ex:result['passed']=False;result['native_close_error']=str(ex)
        for fd in (binary_fd,lock_fd):
            if fd is not None:
                try:os.close(fd)
                except OSError as ex:result['passed']=False;result['descriptor_close_error']=str(ex)
        if head is not None:
            try:
                result['final_head']=loads(read_regular(head_path,65536))
                final=read_regular(outdir/head['artifact'],65536)
                result['final_active_view_sha256']=sha(final)
                need(final==parent_view,'isolated active parent not restored')
                if result['passed']:need(head['generation']==2,'successful event generation')
            except BaseException as ex:result['passed']=False;result['final_slot_error']=str(ex)
        result['runtime_artifacts']=confirmed_runtime_files
        result['resource_snapshot_before_result']=cpu_total()
        result['wall_seconds_before_result']=time.monotonic()-launch_wall_origin
        w.obj('RESULT.json',result)
        outputs=[]
        for file in sorted(outdir.rglob('*')):
            if file.is_file():outputs.append({'name':str(file.relative_to(outdir)),**pin(read_regular(file,2*1024*1024))})
        w.obj('OUTPUT_MANIFEST.json',outputs);w.fsync_root()
        final_cost=cpu_total();wall=time.monotonic()-launch_wall_origin
        py_physical=sum(f.stat().st_size for f in outdir.rglob('*') if f.is_file())
        runtime_receipt_bytes=sum(x['bytes'] for x in confirmed_runtime_files.values())
        resource_pass=final_cost['total_accounted_cpu_seconds']<=24 and wall<60 and py_physical+runtime_receipt_bytes<=8*1024*1024
        terminal={'event':EVENT,'completed':bool(result['passed'] and resource_pass),'post_artifact_fsync':True,
                  'resource_pass':resource_pass,**final_cost,'wall_seconds':wall,'python_output_bytes':py_physical,
                  'confirmed_runtime_artifact_bytes':runtime_receipt_bytes,
                  'output_manifest':pin(read_regular(outdir/'OUTPUT_MANIFEST.json',2*1024*1024)),
                  'new_model_calls':0,'new_DP_calls':0,'new_fit_steps':0}
        print(json.dumps(terminal,sort_keys=True),flush=True)
        need(cpu_total()['total_accounted_cpu_seconds']<=24 and time.monotonic()-launch_wall_origin<60,'post-flush resource limit')
    return 0 if result['passed'] and resource_pass else 1
