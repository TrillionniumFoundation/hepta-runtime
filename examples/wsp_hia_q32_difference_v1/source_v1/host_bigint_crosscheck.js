const C=1n<<40n, LIMIT=1n<<48n;
function need(ok,msg){if(!ok)throw Error(msg)}
function edges(row,r){let es=row.edges.map(([u,v,c,s])=>[4*u+v,u,v,BigInt(c),BigInt(s)]);
 for(let j=0;j<3;j++){let lo=BigInt(row.lower[j]),hi=BigInt(row.upper[j]);if(r!==null){if(lo< -r)lo=-r;if(hi>r)hi=r;}es.push([16+2*j,0,j+1,hi,0n],[17+2*j,j+1,0,-lo,0n]);}return es.sort((a,b)=>a[0]-b[0]);}
function at(row,r){const es=edges(row,r),d=[0n,0n,0n,0n],pred=[null,null,null,null];let last=4;
 for(let pass=0;pass<4;pass++){last=4;for(const edge of es){const[id,u,v,c]=edge;const value=d[u]+c;need(value>-LIMIT&&value<LIMIT,"signed envelope");if(value<d[v]){d[v]=value;pred[v]=edge;last=v;}}
 if(last===4){const point=d.map(x=>x-d[0]);need(es.every(([,u,v,c])=>point[v]-point[u]<=c),"whole feasible graph");return {ok:true,point};}}
 let vertex=last;for(let i=0;i<4;i++){need(pred[vertex]!==null,"cycle predecessor total");vertex=pred[vertex][1];}
 let start=vertex,cycle=[];do{let e=pred[vertex];need(e!==null,"cycle predecessor");cycle.push(e);vertex=e[1];need(cycle.length<=4,"bounded cycle");}while(vertex!==start);cycle.reverse();
 need(cycle.every((e,i)=>e[2]===cycle[(i+1)%cycle.length][1]),"cycle forward endpoints");
 need(new Set(cycle.map(e=>e[1])).size===cycle.length,"simple cycle");
 need(cycle.reduce((s,e)=>s+e[3],0n)<0n,"strict negative cycle");
 return{ok:false,cycle};}
function oracle(row){const d=Array.from({length:4},(_,i)=>Array.from({length:4},(_,j)=>i===j?0n:null));
 for(const[,u,v,c]of edges(row,null))if(d[u][v]===null||c<d[u][v])d[u][v]=c;
 for(let k=0;k<4;k++)for(let i=0;i<4;i++)for(let j=0;j<4;j++)if(d[i][k]!==null&&d[k][j]!==null){const z=d[i][k]+d[k][j];if(d[i][j]===null||z<d[i][j])d[i][j]=z;}
 if(d.some((r,i)=>r[i]<0n))return{ok:false,r:null};
 let r=0n;for(let i=1;i<4;i++){r=[r,-d[0][i],-d[i][0]].reduce((a,b)=>a>b?a:b);for(let j=1;j<4;j++){const numerator=-d[i][j];const half=numerator>=0n?(numerator+1n)/2n:numerator/2n;if(half>r)r=half;}}
 return{ok:true,r};}
const records=[];let max_queries=0;
for(const row of spec.valid){const R=BigInt(row.maximum),o=oracle(row),initial=at(row,R);need(initial.ok===(o.ok&&o.r<=R),"independent feasible result "+row.name);
 let queries=1,result=initial,radius=R,certificate=null;
 if(initial.ok&&row.mode===2){let lo=0n,hi=R;while(lo<hi){const mid=lo+((hi-lo)>>1n),v=at(row,mid);queries++;if(v.ok)hi=mid;else lo=mid+1n;}
 radius=hi;result=at(row,hi);queries++;need(result.ok&&o.r===hi,"minimum closed form "+row.name);if(hi>0n){certificate=at(row,hi-1n);queries++;need(!certificate.ok,"r-1 negative certificate");}}
 need(queries<=44,"query budget");max_queries=Math.max(max_queries,queries);
 records.push({name:row.name,admitted:true,feasible:initial.ok,kind:!initial.ok?2:row.mode===1?1:3,radius:String(radius),queries,
  point:result.ok?result.point.map(String):null,
  cycle:certificate?certificate.cycle.map(e=>e.map(String)):!result.ok?result.cycle.map(e=>e.map(String)):[]});}
return {schema:"wsp-q32-host-bigint-crosscheck-v1",status:"PASS_HOST_BIGINT_ALGEBRA_ONLY",cases:records.length,
  feasible:records.filter(r=>r.feasible).length,infeasible:records.filter(r=>!r.feasible).length,max_queries,records,
  python_source_executed:false,hia_compiler_calls:0,native_calls:0,model_calls:0,DP_calls:0};