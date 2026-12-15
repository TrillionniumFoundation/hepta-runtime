function audit(input,hash){
 let checks=0;
 function ok(x,why){checks++;if(!x)throw new Error(why);}
 function stable(x){return x===null||typeof x!=="object"?JSON.stringify(x):Array.isArray(x)?"["+x.map(stable).join(",")+"]":"{"+Object.keys(x).sort().map(k=>JSON.stringify(k)+":"+stable(x[k])).join(",")+"}";}
 for(const p of input.packages)for(const f of p.files){const h=hash(f.content);ok(h.bytes===f.bytes&&h.sha256===f.sha256,"package file "+f.path);}
 const a=input.before,b=input.after,rd=input.read,status=input.status,ins=input.install;
 for(const k of ["request_id","digest","effects","receipts","intent","execution_source","execution_configuration","account","account_identity_sha256","provider","provider_request_id","adapter_job_id","provision_key","private_input_manifest","created_at","evaluation"])ok(stable(a[k])===stable(b[k]),"preserve "+k);
 ok(stable(b.events.slice(0,a.events.length))===stable(a.events),"event prefix");
 ok(b.events.length===a.events.length+2,"only two new events");
 ok(b.state==="RETIRED_REMOTE_ABSENT"&&b.lease_until===0,"retired state");
 ok(b.submit_lookup.found===true&&b.submit_lookup.ledger_present===true,"current original job found");
 const j=b.submit_lookup.job,e=b.reservation_retirement.evidence;
 ok(j.state==="cancelled"&&Number.isInteger(j.submit_attempts)&&j.submit_attempts===0,"cancelled unstarted");
 ok(j.job_id===a.adapter_job_id&&j.code_sha256===a.execution_source.sha256,"original job and envelope");
 ok(j.local_only_cancel===true&&j.cloud_execution_stopped===false,"no false cloud stop");
 ok(e.assignment_count===0&&e.current_resource_state==="REMOTE_ABSENT_OBSERVED","empty observation");
 ok(e.atomic_provider_snapshot===false&&e.future_runtime_absence_proven===false,"absence scope");
 ok(e.provider_release_success_claimed===false&&b.reservation_retirement.remote_mutation_performed===false,"no invented provider release");
 ok(e.local_cancellation.unknown_input_put_preserved===true&&e.local_cancellation.provider_unassign_performed_by_retirement===false,"retained unknown upload");
 const freshness=(Date.parse(b.reservation_retirement.at)-Date.parse(e.observed_at))/1000;
 ok(freshness>=0&&freshness<=60,"fresh inventory");
 ok(b.reservation_retirement.original_request_must_not_be_replayed===true,"no old replay");
 ok(rd.job_id===input.job_id&&status.job_id===input.job_id,"same H job");
 ok(status.state==="succeeded"&&status.exit_code===0&&status.output_complete===true&&status.output_durable===true&&status.terminal_publication_confirmed===true&&!status.timed_out,"authoritative terminal");
 ok(rd.stdout.offset===0&&rd.stdout.eof===true&&rd.stdout.next_offset===12576&&rd.stdout.size===12576,"complete stream");
 ok(rd.stdout.text===input.stdout,"byte text identity");
 ok([...input.stdout].every(c=>c.charCodeAt(0)<128),"stdout ASCII");
 ok(rd.stdout.bytes_hex===Array.from(input.stdout,c=>c.charCodeAt(0).toString(16).padStart(2,"0")).join(""),"hex identity");
 ok(rd.stderr.size===0&&rd.stderr.bytes_hex===""&&rd.stderr.eof===true,"empty stderr");
 ok(ins.status==="STAGED_CLEANUP_ONLY"&&ins.regular_new_files===21,"install scope");
 ok(ins.provider_calls===0&&ins.entry_executions===0&&ins.native_calls===0&&ins.old_file_writes===0&&ins.registry_writes===0,"install effects");
 ok(ins.closure.length===21&&new Set(ins.closure.map(f=>f.path)).size===21,"closure size");
 ok(ins.closure.some(f=>f.sha256==="b662e55c7f67f131a02a83a9c0d5579c05d829d4ed01ffe65addacf3805df633"&&f.bytes===12307),"retirement source");
 ok(ins.closure.some(f=>f.sha256==="dcdeb2d6c3c15b3897d9db30475df54312097add7fc40a713cf07a6ca8948001"&&f.bytes===119906),"reviewed cleanup base");
 return {schema:"root-fixed66-original-retirement-audit-v1",status:"PASS",checks,job_id:input.job_id,request_id:b.request_id,retirement_at:b.reservation_retirement.at,inventory_observed_at:e.observed_at,freshness_seconds:freshness,history_prefix_events:a.events.length,total_events:b.events.length,state:b.state,submit_attempts:j.submit_attempts,assignment_count:e.assignment_count,stdout:hash(input.stdout),provider_release_claimed:false,original_request_replay_allowed:false,new_native_scientific_runs:0,scope:"Independent root byte/identity/history/receipt review of the one original retirement. No new provider lookup, model, solver, native execution or global quiescence claim."};
}
