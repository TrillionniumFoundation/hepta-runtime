function sha256ASCII(s){
 const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
 const H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
 const n=s.length;const data=new Uint8Array(Math.ceil((n+9)/64)*64);for(let i=0;i<n;i++){const c=s.charCodeAt(i);if(c>127)throw Error("nonASCII");data[i]=c;}data[n]=128;let bits=n*8;for(let j=0;j<8;j++){data[data.length-1-j]=bits%256;bits=Math.floor(bits/256);}
 const ro=(x,n)=>(x>>>n)|(x<<(32-n));const w=new Uint32Array(64);
 for(let offset=0;offset<data.length;offset+=64){for(let i=0;i<16;i++)w[i]=(data[offset+4*i]<<24)|(data[offset+4*i+1]<<16)|(data[offset+4*i+2]<<8)|data[offset+4*i+3];for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ro(x,7)^ro(x,18)^(x>>>3))+w[i-7]+(ro(y,17)^ro(y,19)^(y>>>10)))>>>0;}let[a,b,c,d,e,f,g,h]=H;for(let i=0;i<64;i++){const t1=(h+(ro(e,6)^ro(e,11)^ro(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0;const t2=((ro(a,2)^ro(a,13)^ro(a,22))+((a&b)^(a&c)^(b&c)))>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}const z=[a,b,c,d,e,f,g,h];for(let i=0;i<8;i++)H[i]=(H[i]+z[i])>>>0;}return H.map(x=>x.toString(16).padStart(8,"0")).join("");}
function exactObject(raw,key){
 const needle='\n  "'+key+'": ';
 const start=raw.indexOf(needle);
 if(start<0||raw.indexOf(needle,start+needle.length)>=0)throw Error("unique top-level field "+key);
 let pos=start+needle.length;while(/\s/.test(raw[pos]))pos++;
 const begin=pos;let depth=0,quoted=false,escape=false;
 for(;pos<raw.length;pos++){
  const c=raw[pos];
  if(quoted){if(escape)escape=false;else if(c==="\\")escape=true;else if(c==='"')quoted=false;continue;}
  if(c==='"'){quoted=true;continue;}
  if(c==="{"||c==="[")depth++;
  else if(c==="}"||c==="]"){depth--;if(depth===0)return raw.slice(begin,pos+1);}
 }
 throw Error("incomplete field "+key);
}
function actualMethods(source){
 let cls=null,rows=[];
 for(const line of source.split("\n")){
  const c=/^class (\w+)\(/.exec(line);if(c)cls=c[1];
  const m=/^ +def (test_\w+)\(/.exec(line);if(m)rows.push([cls,m[1]]);
 }
 return rows.sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
}
function verifyActual(reportRaw,inputSource,clockSource,inputStderr,clockStderr){
 function req(ok,message){if(!ok)throw Error(message);}
 req(reportRaw.length===257792&&sha256ASCII(reportRaw)==="b7efd9e15719a7e68c882b4b0e9d7e6bf00e2c2b1f9aab1a41b8ac46c381775f","complete original report pin");
 const q=JSON.parse(reportRaw);
 req(q.status==="SOURCE_CONTROLS_PASS"&&q.tests_passed===64&&q.groups.length===2,"actual 64 status");
 req(q.outer_seconds===300&&q.per_module_seconds===60&&q.cleanup_seconds===3&&q.elapsed_seconds<300,"original budgets");
 req(q.native_executed===false&&q.complete_144_statements_executed===false&&q.HOME_inherited===true,"source-only scope");
 req(exactObject(reportRaw,"source_before")===exactObject(reportRaw,"source_after"),"lossless 19 source nine-field equality");
 req(exactObject(reportRaw,"retained_before")===exactObject(reportRaw,"retained_after"),"lossless 211 retained nine-field equality");
 req(Object.keys(q.source_before).length===19&&Object.keys(q.retained_before).length===211,"physical source domains");
 const checked=[];
 for(const [index,source,stderr,count,name] of [[0,inputSource,inputStderr,27,"test_inputs.py"],[1,clockSource,clockStderr,37,"candidate/test_gate_current.py"]]){
  const g=q.groups[index],expected=actualMethods(source),actual=[];
  req(expected.length===count,"complete actual source methods");
  req(q.source_before[name].pin.bytes===source.length&&q.source_before[name].pin.sha256===sha256ASCII(source),"actual test complete source binding");
  req(g.status==="SOURCE_CONTROLS_PASS"&&g.returncode===0&&g.module_seconds===60&&g.cleanup_seconds===3&&g.elapsed_seconds<60,"original child terminal");
  req(g.cleanup.complete&&g.cleanup.observed_echild&&g.cleanup.remaining_children.length===0&&g.cleanup.errors.length===0&&g.cleanup.cleanup_seconds===3&&g.cleanup.elapsed_seconds<3&&g.process_group_absent===true,"actual original owner cleanup");
  req(Number.isInteger(g.pid)&&g.pid>0&&Number.isInteger(g.start_ticks)&&g.start_ticks>0,"actual PID/starttime");
  req(g.stdout.bytes===0&&g.stderr.bytes===stderr.length&&g.stderr.sha256===sha256ASCII(stderr),"complete actual streams");
  for(const line of stderr.split("\n")){const m=/^(test_\w+) \(__main__\.(\w+)\.\1\) \.\.\. (ok|FAIL|ERROR|skipped.*)$/.exec(line);if(m)actual.push([m[2],m[1],m[3]]);}
  const sorted=actual.map(x=>x.slice(0,2)).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  req(actual.length===count&&actual.every(x=>x[2]==="ok")&&JSON.stringify(sorted)===JSON.stringify(expected),"all original raw method IDs");
  req(new RegExp("Ran "+count+" tests in [0-9.]+s\\s+OK\\s*$").test(stderr),"actual full unittest terminal");
  checked.push({group:g.group,count,pid:g.pid,start_ticks:g.start_ticks,command:g.command,elapsed_seconds:g.elapsed_seconds,cleanup:g.cleanup,all_source_methods_and_raw_stderr_equal:true,stdout:g.stdout,stderr:g.stderr});
 }
 return{schema:"hepta.runtime.r11-input-clock-independent-readback.v1",status:"SOURCE_COMPONENT_CONTROLS_PASS",original_report:q.groups?{bytes:reportRaw.length,sha256:sha256ASCII(reportRaw),git_blob:"3d238748047b2461995bcb4efc3d095d8b8ee683"}:null,groups:checked,actual_elapsed_seconds:q.elapsed_seconds,python:q.python,owner:q.owner,actual_source_files:19,retained_source_files:211,lossless_raw_nine_field_comparison:true,tests:64,whole_original900_qualified:false,formal_product_layout_not_executed_by_this_report:true};
}
