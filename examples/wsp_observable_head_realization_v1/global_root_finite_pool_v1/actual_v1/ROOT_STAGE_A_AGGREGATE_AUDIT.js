function audit(r,pool){
let checks=0;
const need=(v,m)=>{checks++;if(!v)throw Error(m)};
const abs=x=>x<0n?-x:x;
const gcd=(a,b)=>{a=abs(a);b=abs(b);while(b){const t=a%b;a=b;b=t;}return a};
const norm=(a,b)=>{if(b<0n){a=-a;b=-b}const g=gcd(a,b);return[a/g,b/g]};
const q=s=>{need(typeof s==="string"&&/^-?\d+(?:\/\d+)?$/.test(s),"rational");const z=s.split("/");return norm(BigInt(z[0]),BigInt(z[1]||"1"));};
const add=(x,y)=>{const g=gcd(x[1],y[1]);return norm(x[0]*(y[1]/g)+y[0]*(x[1]/g),x[1]*(y[1]/g));};
const cmp=(x,y)=>{const a=x[0]*y[1],b=y[0]*x[1];return a<b?-1:a>b?1:0};
const fmt=x=>x[1]===1n?String(x[0]):x[0]+"/"+x[1];
const mean=(a,n)=>norm(a[0],a[1]*BigInt(n));
const aggregate=roots=>{let total=[0n,1n];const groups={};need(Object.keys(roots).length===64,"64 roots");for(const split of ["iid","ood"])for(const law of ["independent","learned"]){let sum=[0n,1n];for(let i=0;i<16;i++){const key=split+"_"+String(i).padStart(2,"0")+"/"+law;need(Object.hasOwn(roots,key),"complete root key");sum=add(sum,q(roots[key]));}groups[split+"/"+law]=mean(sum,16);total=add(total,sum);}return{mean:mean(total,64),groups};};
const old=aggregate(r.baseline_roots_exact);need(cmp(old.mean,q(r.baseline_aggregate.equal64_mean_exact))===0,"baseline aggregate");for(const g in old.groups)need(cmp(old.groups[g],q(r.baseline_aggregate.group_means_exact[g]))===0,"baseline group");
const reports=[];need(pool.length===12,"fixed12");for(let i=0;i<12;i++){const p=pool[i],v=r.pool_reports[String(i)];need(p.ordinal===i&&v.status==="REFERENCE_VALUES_COMPLETE"&&v.duplicate_of_ordinal===null,"all reports");const a=aggregate(v.root_values_exact);need(cmp(a.mean,q(v.aggregate.equal64_mean_exact))===0,"candidate aggregate");for(const g in a.groups)need(cmp(a.groups[g],q(v.aggregate.group_means_exact[g]))===0,"candidate group");let counts=0;for(const [k,x]of Object.entries(v.world_law_reports)){need(cmp(q(x.root_exact),q(v.root_values_exact[k]))===0,"world root");const delta=add(q(x.root_exact),[-q(r.baseline_roots_exact[k])[0],q(r.baseline_roots_exact[k])[1]]);need(cmp(delta,q(x.root_delta_exact))===0,"root delta");need([x.positive,x.negative,x.zero].every(Number.isSafeInteger),"state signs");counts+=x.positive+x.negative+x.zero;}need(counts===30132,"all state count each point");const gain=add(a.mean,[-old.mean[0],old.mean[1]]);reports.push({ordinal:i,gain:fmt(gain),abs_delta:fmt([abs(q(p.actual_delta_exact)[0]),q(p.actual_delta_exact)[1]]),positive:gain[0]>0n});}
const selected=reports.filter(x=>x.positive).sort((x,y)=>cmp(q(y.gain),q(x.gain))||cmp(q(x.abs_delta),q(y.abs_delta))||x.ordinal-y.ordinal).slice(0,2).map(x=>x.ordinal);need(JSON.stringify(selected)===JSON.stringify(r.selected_ordinals),"selected actual");
return{schema:"hepta.wsp.root.fixed12-retained-arithmetic-audit.v1",status:"PASS_ALL12_EXACT_AGGREGATES_AND_SELECTION",checks,baseline_roots:64,candidate_roots:768,candidate_all_state_count_checks:12,selected_ordinals:selected,positive_reference_points:reports.filter(x=>x.positive).length,model_calls:0,DP_calls:0,solver_calls:0,checkpoints_written:0,root_rows_and_means_verified_only:true,scope:"Independent BigInt fraction addition and cross multiplication over retained RESULTS; not a new DP, whole value-vector proof or model forward."};
}
