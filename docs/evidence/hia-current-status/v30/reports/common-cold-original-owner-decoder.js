return function decodeOwner(raw) {
 if (!(raw instanceof Uint8Array) || raw.length<256) throw Error("owner raw");
 const v=new DataView(raw.buffer,raw.byteOffset,raw.byteLength), w=Array.from({length:32},(_,i)=>v.getBigUint64(i*8,true));
 if(w[0]!==3544423407124826440n || w[18]>4096n || w[16]>16384n) throw Error("owner header");
 if(BigInt(raw.length)!==256n+w[18]*48n+w[16]*40n)throw Error("exact owner length");
 if(w[6]!==180n || w[7]!==3000000000n || w[5]-w[4]!==180000000000n || w[20]-w[19]!==3000000000n)throw Error("original budget changed");
 const children=Array.from({length:Number(w[18])},(_,i)=>Array.from({length:6},(_,j)=>v.getBigUint64(256+i*48+j*8,true)));
 const events=Array.from({length:Number(w[16])},(_,i)=>Array.from({length:5},(_,j)=>v.getBigUint64(256+Number(w[18])*48+i*40+j*8,true)));
 const key=c=>c[0].toString()+":"+c[1].toString();
 if(new Set(children.map(key)).size!==children.length)throw Error("duplicate child identity");
 for(const c of children)if(c[4]!==w[2] || c[5]>3n)throw Error("child binding");
 for(let i=0;i<events.length;i++){const e=events[i];if(e[0]<1n||e[0]>5n||e[1]<w[4]||e[1]>w[23]||(i&&e[1]<events[i-1][1]))throw Error("event order");
  if(e[0]===2n||e[0]===4n||e[0]===5n){const c=children.find(c=>c[0]===e[2]&&c[1]===e[3]);if(!c)throw Error("unbound event");}
 }
 const perChild=children.map(c=>{
  const discovery=events.filter(e=>e[0]===2n&&e[2]===c[0]&&e[3]===c[1]&&e[4]===c[2]);
  const kill=events.filter(e=>e[0]===4n&&e[2]===c[0]&&e[3]===c[1]&&e[4]===9n);
  const reap=events.filter(e=>e[0]===5n&&e[2]===c[0]&&e[3]===c[1]);
  if(discovery.length!==1 || kill.length!==Number(c[5]&1n) || reap.length!==Number((c[5]&2n)>>1n))throw Error("child flags disagree with events");
  return {pid:Number(c[0]),starttime:Number(c[1]),parent_at_discovery:Number(c[2]),pgrp:Number(c[3]),flags:Number(c[5]),kill_events:kill.length,reap_events:reap.length};
 });
 let derived=0;
 if(w[9]!==0n||w[11]!==1n||w[22]!==1n)derived=1;
 if(w[10]!==0n)derived=2;
 if(w[15]!==0n)derived=3;
 if(w[14]!==0n)derived=4;
 if(w[12]!==1n||w[13]!==1n||w[21]!==0n||w[17]!==0n)derived=5;
 if(w[1]!==BigInt(derived))throw Error("status does not match official precedence");
 return {schema:"hepta.original-owner-structural-failure-reader.v1",source_owner_git_blob:"37283df71cac4ed842bd8545f56c7ee159452094",
 header_u64_decimal:w.map(String),children_u64_decimal:children.map(c=>c.map(String)),events_u64_decimal:events.map(c=>c.map(String)),
 bytes:raw.length,status:Number(w[1]),derived_status:derived,timed_out:w[10]===1n,
 request_budget_ns:Number(w[5]-w[4]),request_to_cleanup_ns:Number(w[19]-w[4]),cleanup_budget_ns:Number(w[20]-w[19]),
 cleanup_to_report_ns:Number(w[23]-w[19]),report_exceeded_cleanup_deadline_ns:Number(w[23]-w[20]),
 cleanup_within_original_deadline:w[23]<=w[20],cleanup_timed_out:w[21]===1n,
 leader_wait_observed:w[11]===1n,leader_reaped:w[22]===1n,final_proc_scan_empty:w[12]===1n,kernel_echild:w[13]===1n,
 last_scan_child_count:Number(w[24]),last_scan_count_is_not_current_liveness:true,per_child:perChild,
 all_recorded_children_reaped:perChild.every(c=>c.reap_events===1),native_executed_by_reader:false,
 qualification_granted:false,original_gate_failure_reclassified:false};
}
