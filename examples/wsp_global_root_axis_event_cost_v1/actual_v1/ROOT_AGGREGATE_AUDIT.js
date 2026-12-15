function auditAxisCost(texts,sha){
let checks=0;const ok=(x,m)=>{checks++;if(!x)throw Error(m)};
const parseExact=s=>JSON.parse(s.replace(/("(?:\\.|[^"\\])*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g,(all,q,n)=>q?q:/^-?\d{16,}$/.test(n)?'"'+n+'"':n));
const r=parseExact(texts.results),c=parseExact(texts.complete),m=parseExact(texts.manifest),o=parseExact(texts.owner);
ok(JSON.stringify(sha(texts.results))===JSON.stringify(c.results),"result pin");
ok(JSON.stringify(sha(texts.manifest))===JSON.stringify(c.manifest),"manifest pin");
ok(r.status===c.status&&r.status==="COMPLETE_EVENT_COST_ONLY_NO_VALUE_SWEEP","status");
ok(JSON.stringify(r.counts)===JSON.stringify(c.counts),"counter linkage");
ok(o.reaped===true&&o.exit_code===0&&o.new_key_retry===false,"owner terminal");
ok(r.reference_optimum_established===false&&r.candidate_objective_values_computed===0,"not value sweep");
const gcd=(a,b)=>{a=a<0n?-a:a;while(b){let t=a%b;a=b;b=t}return a};
const F=(n,d=1n)=>{if(d<0n){n=-n;d=-d}const g=gcd(n,d);return[n/g,d/g]};
const add=(a,b)=>F(a[0]*b[1]+b[0]*a[1],a[1]*b[1]);const sub=(a,b)=>F(a[0]*b[1]-b[0]*a[1],a[1]*b[1]);
const cmp=(a,b)=>a[0]*b[1]-b[0]*a[1];
const fromText=s=>{const [n,d]=s.split("/");return F(BigInt(n),d?BigInt(d):1n)};
const sign=1n<<63n,max=0x7fefffffffffffffn;
const fv=b=>{let e=Number((b>>52n)&2047n),n=b&((1n<<52n)-1n);ok(e!==2047,"finite");let p=e?e-1075:-1074;if(e)n|=1n<<52n;let x=p>=0?F(n<<BigInt(p)):F(n,1n<<BigInt(-p));return b&sign?[-x[0],x[1]]:x};
const rank=b=>b&sign?max-(b&(sign-1n)):max+1n+b;
const word=k=>k<=max?sign|(max-k):k-max-1n;
let sums={rows:0,edges:0,groups:0,events:0,regions:0,states:0,logical:0},axes={};
for(const [a,z]of Object.entries(r.axis_reports)){
const d=z.domain,lo=BigInt(d.lower_rank),hi=BigInt(d.upper_rank),pr=BigInt(d.parent_rank);
const pb=BigInt("0x"+d.parent_word_hex),lb=BigInt("0x"+d.lower_word_hex),ub=BigInt("0x"+d.upper_word_hex),pv=fv(pb),L=sub(pv,F(1n,16n)),U=add(pv,F(1n,16n));
ok(rank(pb)===pr&&rank(lb)===lo&&rank(ub)===hi,"word/rank identity");
ok(hi-lo+1n===BigInt(d.finite_word_count),"word count");
ok(lo<=pr&&pr<=hi,"parent inside");
ok(cmp(fv(lb),fromText(d.lower_value_exact))===0n&&cmp(fv(ub),fromText(d.upper_value_exact))===0n,"exact endpoints");
ok(cmp(fv(lb),L)>=0&&cmp(fv(ub),U)<=0,"closed box");
ok(cmp(fv(word(lo-1n)),L)<0&&cmp(fv(word(hi+1n)),U)>0,"adjacent exclusion");
ok(d.includes_negative_zero===(lo<=rank(sign)&&rank(sign)<=hi),"minus zero");
ok(d.includes_positive_zero===(lo<=rank(0n)&&rank(0n)<=hi),"plus zero");
let rows=0,edges=0,groups=0,down=0,up=0,events=0;
for(const w of Object.values(r.world_reports)){
const x=w.axes[a];ok(Object.values(x.kinds).reduce((s,v)=>s+v,0)===w.states,"state class sum");
ok(x.groups===x.downward_groups+x.upward_groups&&x.local_policy_regions===x.groups+1,"local groups");
groups+=x.groups;down+=x.downward_groups;up+=x.upward_groups;events+=x.kinds.INTERIOR_GRID_EVENT??0;
for(const law of ["learned","independent"]){rows+=x.by_law[law].future_incremental_row_upper;edges+=x.by_law[law].future_incremental_edge_product_upper;}
}
ok(rows===z.world_law_row_upper&&edges===z.world_law_edge_product_upper,"axis work sum");
ok(groups===z.world_local_groups&&down===z.downward_groups&&up===z.upward_groups,"axis group sum");
ok(events===z.state_events,"axis events");
ok(z.reference_policy_regions===z.global_group_count+1,"global regions");
sums.rows+=rows;sums.edges+=edges;sums.groups+=groups;sums.events+=events;sums.regions+=z.reference_policy_regions;
axes[a]={finite_word_count:d.finite_word_count,reference_policy_regions:z.reference_policy_regions,state_events:z.state_events,row_upper:rows,edge_product_upper:edges};
}
for(const w of Object.values(r.world_reports)){sums.states+=w.states;sums.logical+=w.logical_bytes}
ok(Object.keys(r.world_reports).length===32&&sums.states===15066,"world count");
ok(sums.logical===r.logical_spool_bytes,"logical bytes");
ok(sums.rows===35188&&sums.rows===r.counts.future_incremental_row_upper,"total rows");
ok(sums.edges===77848&&sums.edges===r.counts.future_incremental_edge_product_upper,"total products");
ok(2*sums.groups===r.counts.world_law_event_groups,"two law groups");
ok(sums.regions===2938&&sums.events===3379,"regions/events totals");
for(const k of ["baseline_value_DP","candidate_objective_values","candidate_value_DP","model_forward","native_calls","new_H_capture","new_checkpoint_writes","risk_distribution_DP","solver_calls","training_steps"])ok(r.counts[k]===0,"zero "+k);
ok(Object.keys(m.files).length===70,"original manifest");
return{schema:"root-independent-axis-cost-aggregate-audit-v1",status:"PASS",checks,axes,totals:sums,integer_parser:"original unsafe integer tokens preserved as decimal strings then BigInt",scope:"aggregate counts and exact binary64 closed-box endpoints; does not recompute original per-state thresholds or ancestor sets",new_model:0,new_native:0,new_value_DP:0,source_result:sha(texts.results)};
}
