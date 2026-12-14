function checkCells(cells,result){
const gcd=(a,b)=>{a=a<0n?-a:a;b=b<0n?-b:b;while(b){const t=a%b;a=b;b=t;}return a;};
const norm=(n,d)=>{if(d<=0n)throw Error("denominator");const g=gcd(n,d);return[n/g,d/g];};
const read=x=>{const v=x.split("/");if(v.length>2)throw Error("fraction");return norm(BigInt(v[0]),BigInt(v[1]||"1"));};
const add=(a,b)=>norm(a[0]*b[1]+b[0]*a[1],a[1]*b[1]);
const sub=(a,b)=>norm(a[0]*b[1]-b[0]*a[1],a[1]*b[1]);
const cmp=(a,b)=>{const n=a[0]*b[1]-b[0]*a[1];return n<0n?-1:n>0n?1:0;};
const fmt=a=>a[1]===1n?String(a[0]):String(a[0])+"/"+String(a[1]);
const need=(x,m)=>{if(!x)throw Error(m);};
need(cells.length===183&&result.counters.unique_events===90,"full region count");
const keys=cells[0].groups.map(g=>g.world_id+"|"+g.law),means=[],feasible=[];
let firstNegativeRoot=null;
for(let i=0;i<cells.length;i++){
 const c=cells[i];need(c.index===i&&c.groups.length===4,"ordered four groups");
 let sum=[0n,1n],ok=true;
 for(let k=0;k<4;k++){
  const g=c.groups[k],delta=read(g.root_delta_exact),minimum=read(g.minimum_exact),maximum=read(g.maximum_exact);
  need(keys[k]===g.world_id+"|"+g.law,"same world law");
  need(g.negative+g.zero+g.positive===[459,459,545,545][k],"all states");
  need(cmp(minimum,maximum)<=0&&cmp(minimum,delta)<=0&&cmp(delta,maximum)<=0,"root in extrema");
  need((minimum[0]<0n)===(g.negative>0)&&(maximum[0]>0n)===(g.positive>0),"count sign");
  need(cmp(sub(read(g.root_value_exact),read(cells[0].groups[k].root_value_exact)),delta)===0,"root base difference");
  sum=add(sum,delta);ok=ok&&g.negative===0;
  if(delta[0]<0n&&firstNegativeRoot===null)firstNegativeRoot=i;
 }
 const mean=norm(sum[0],sum[1]*4n);
 need(fmt(mean)===c.equal_four_root_mean_delta_exact&&ok===c.all_state_nondrop_all_four_groups,"exact mean and feasible");
 means.push(mean);feasible.push(ok);
 if(i===0||i===cells.length-1)need(c.region.kind==="endpoint"&&c.region.alpha_exact===(i===0?"0":"1"),"endpoints");
 else if(i%2===0)need(c.region.kind==="event_point"&&c.region.event_index===i/2-1,"event ordering");
 else need(c.region.kind==="open_cell"&&c.region.nonempty_open_interval_certified===true,"certified open cell");
}
const best=means.reduce((a,b)=>cmp(a,b)>=0?a:b),feasibleIndices=feasible.flatMap((v,i)=>v?[i]:[]);
const feasibleBest=feasibleIndices.map(i=>means[i]).reduce((a,b)=>cmp(a,b)>=0?a:b);
const unconstrained=means.flatMap((v,i)=>cmp(v,best)===0?[i]:[]);
const constrained=feasibleIndices.filter(i=>cmp(means[i],feasibleBest)===0);
need(fmt(best)===result.unconstrained_diagnostic_optimum.mean_delta_exact&&fmt(feasibleBest)===result.feasible_optimum.mean_delta_exact,"reported optimum");
need(JSON.stringify(unconstrained)===JSON.stringify(result.unconstrained_diagnostic_optimum.all_tied_region_indices)&&JSON.stringify(constrained)===JSON.stringify(result.feasible_optimum.all_tied_region_indices),"all ties");
need(feasibleIndices.join(",")==="0,1"&&firstNegativeRoot===28,"observed zero-gain region boundary");
need(unconstrained.every(i=>cells[i].groups.every(g=>read(g.root_delta_exact)[0]===0n)),"individual root zero on diagnostic plateau");
need(JSON.stringify(cells[0].world_policy_word_sha256)===JSON.stringify(cells[1].world_policy_word_sha256),"feasible policy unchanged");
const firstPositive=keys.map((key,k)=>({key,region:cells.findIndex(c=>read(c.groups[k].root_delta_exact)[0]>0n)}));
need(result.counters.world_law_DP_completed===cells.length*4&&result.counters.world_law_DP_passes===cells.length*4,"DP count");
return{schema:"root-independent-exact-cell-summary-audit-v1",status:"PASS",cells_checked:cells.length,
feasible_regions:feasibleIndices,constrained_optimum_exact:fmt(feasibleBest),unconstrained_optimum_exact:fmt(best),
unconstrained_maximizer_regions:unconstrained,first_negative_root_region:firstNegativeRoot,
first_positive_root_regions:firstPositive,new_DP:0,new_model_calls:0,new_input_array_decode:0,
scope:"Independent BigInt arithmetic on every retained public cell summary, root-value differences, signs and all ties. It does not reexecute scientific DP or independently read private state vectors/geometry."};
}
