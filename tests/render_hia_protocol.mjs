// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Regenerate the bounded v2 protocol checker for source review.
// This optional authoring tool sees only the pinned public tool catalog.
// It does not assemble or execute code and cannot read the transcript.
//
//   node tests/render_hia_protocol.mjs HEPTA_ROOT > reader.hepta
//   cmp reader.hepta tests/protocol_transcript.hepta

import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';

function render(catalogBytes) {
  const lines=['hia-asm.v2 hepta.hia.program.v9 protocol_transcript',
  '# Copyright 2026 TrillionniumFoundation',
  '# SPDX-License-Identifier: Apache-2.0',
  '# Audit compact, pre-admitted SDK v2 exchanges. This is a bounded offline',
  '# transcript reader. It does not issue receipts or authorize slot changes.',
  '# f0 consumes the whole trace. The only success writes 24 output bytes.',
  '# f1 through f5 project exact spans from schema-checked compact JSON.',
  '# f6 through f10 check both encodings, IDs, routing and the two handshakes.',
  '# f11 through f14 check continuity and dispatch the script semantics.',
  '# Later functions check the phases. f3 compares literals as LE words.'];

  let serial=0, env={}, types={}, nfn=0, ret='u64', blockcount=0;
  // Compact SSA emission. Each block explicitly passes its live values.
  const D='readbuf',M='mutbuf',B='bool',N='usize',L='u64',Q='u32',Y='u8';
  // Assign deterministic literal IDs and scratch slots in first-use order.
  const lit=[], ids=new Map(), slots=new Map();
  const st=s=>lines.push('  '+s), c=s=>lines.push('# '+s), id=s=>{if(!ids.has(s)){ids.set(s,lit.length+1);lit.push(s)}return ids.get(s)};
  const slot=s=>{if(!slots.has(s))slots.set(s,slots.size*8);return slots.get(s)};
  const word=s=>[...s].reverse().reduce((n,k)=>n*256n+BigInt(k.charCodeAt(0)),0n);
  const name=s=>s+(++serial), sig=()=>Object.entries(env).map(([k,v])=>v+':'+types[v]).join(',');
  function fn(n,note,args,r=L){if(nfn++)lines.push('end');c(note);serial=0;blockcount=0;ret=r;types={};env={};for(let [k,t]of Object.entries(args)){env[k]=k;types[k]=t}lines.push('fn f'+n+'('+sig()+') -> ('+r+') effects(read,write,trap) entry(start)','block start(*)')}
  const at=k=>env[k]||k, get=keys=>keys.map(at).join(','), op=(a,t,x)=>{let v=name(a);types[v]=t;st(v+':'+t+' = '+x);return v};
  const k=(num,t=L,n='n')=>op(n,t,'const '+num), cast=(v,t)=>types[at(v)]===t?at(v):op('as',t,'int.cast('+at(v)+') {"mode":"wrap"}');
  const math=(x,y,o='add',t=L)=>op(o,t,'int.'+o+'.'+((o==='div'||o==='rem')?'checked':'wrap')+'('+at(x)+','+(typeof y==='number'?k(y,t):at(y))+')');
  const add=(x,y)=>math(x,y), sub=(x,y)=>math(x,y,'sub'), cmp=(x,y,o='eq')=>op(o,B,'compare.'+o+'('+at(x)+','+(typeof y==='number'?k(y,types[at(x)]):at(y))+')');
  const eq=cmp,ne=(x,y)=>cmp(x,y,'ne'),ge=(x,y)=>cmp(x,y,'ge'),le=(x,y)=>cmp(x,y,'le'),gt=(x,y)=>cmp(x,y,'gt'),lt=(x,y)=>cmp(x,y,'lt');
  const and=(...args)=>args.reduce((x,y)=>op('both',B,'bool.and('+at(x)+','+at(y)+')')),or=(...args)=>args.reduce((x,y)=>op('either',B,'bool.or('+at(x)+','+at(y)+')'));
  const sel=(v,a,b)=>op('pick',types[at(a)],'select('+at(v)+','+at(a)+','+at(b)+')');
  const len=(buf='data')=>cast(op('extent',N,'buffer.len('+at(buf)+')'),L);
  const pos=v=>typeof v==='number'?k(v,N):cast(v,N);
  const ld=(offset,buf='data')=>op('word',L,'buffer.load.u64.le('+at(buf)+','+pos(offset)+')');
  const by=(offset,buf='data')=>op('byte',Y,'buffer.load('+at(buf)+','+pos(offset)+')');
  const put=(offset,src,buf='work')=>st('_ = buffer.store.u64.le('+at(buf)+','+pos(offset)+','+at(src)+')');
  const call=(n,...args)=>op('call',L,'call('+args.map(x=>typeof x==='number'?k(x):at(x)).join(',')+') {"function":"f'+n+'"}');
  const label=(next,params)=>next+'('+get(params)+')';
  const jump=(target,...params)=>st('jump '+label(target,params));
  const br=(flag,yes,yparams,no='refuse',nparams=[])=>st('branch '+at(flag)+' '+label(yes,yparams)+' '+label(no,nparams));
  function block(label,keys=[],ty={}){env={};for(let key of keys){let v=name(key);env[key]=v;types[v]=ty[key]||({data:D,work:M,out:M}[key])||L}lines.push('block '+label+'('+sig()+')')}
  const keep=(flag,keys,label='ok'+(++blockcount))=>{br(flag,label,keys);block(label,keys)};
  const done=x=>st('ret('+(typeof x==='number'?k(x,ret):at(x))+')'),fail=()=>{block('refuse');done(0)};
  const mz=(at,s)=>call(3,'data',at,id(s)),field=(at,s)=>call(2,'data',at,id(JSON.stringify(s)+':')),end=x=>call(1,'data',x),exact=(a,b)=>gt(call(5,'data',a,b),0);
  const is=(at,s)=>gt(mz(at,s),0);

  const tool=JSON.parse(catalogBytes).tools.map(row=>row.name);
  for(let i=0;i<16;i++)id(i===15?tool[11]:i<11?tool[i]:'unassigned'+(i+1));
  const init=JSON.stringify({jsonrpc:"2.0",method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"sdk-fixture",version:"1"}},id:1});
  const ack=JSON.stringify({jsonrpc:"2.0",id:1,result:{protocolVersion:"2025-06-18",capabilities:{tools:{},resources:{}},serverInfo:{name:"hepta-hia",version:"1"}}})+'\n';
  const notif=JSON.stringify({jsonrpc:"2.0",method:"notifications/initialized",params:{}});
  const prefix='{"jsonrpc":"2.0","method":"tools/call","params":{"name":"',argtag='","arguments":',seqtag='},"id":';
  const response='{"jsonrpc":"2.0","id":', content=',"result":{"content":[{"type":"text","text":"',body=err=>'"}],"isError":'+err+',"structuredContent":',tail='}}\n';
  const catalog='e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9';



  {
  fn(0,'HIATR001 followed by u64 lengths of request, admitted arguments, domain, reply, then 64 route bytes, 64 digest bytes and four payloads.',{data:D,out:M,work:M},Q);
  keep(and(ge(len(),8),le(len(),16777216),ge(len('out'),24),ge(len('work'),512)),['data','out','work']);
  br(eq(ld(0),k(word('HIADOC01'))),'evidence',['data','out','work'],'protocol',['data','out','work']);
  block('evidence',['data','out','work']);
  done(cast(call(75,'data','out','work'),Q));
  block('protocol',['data','out','work']);
  keep(eq(ld(0),k(word('HIATR001'))),['data','out','work']);
  st('_ = buffer.fill_range('+at('work')+','+k(0,N)+','+k(512,N)+','+k(0,Y)+')');
  jump('loop','data','out','work',k(8),k(1),k(1));
  const p=['data','out','work','offset','seq','phase'];
  block('loop',p);
  br(eq('offset',len()),'sealed',p,'pending',p);
  block('pending',p);
  put(496,'seq');put(504,'phase');
  keep(and(le(add('offset',160),len()),le('seq',99),le('phase',30)),p);
  let z=[0,8,16,24].map(n=>ld(add('offset',n)));
  keep(and(...z.map(v=>le(v,16777216))),p);
  const next=[0,8,16,24].reduce((n,b)=>add(n,ld(add('offset',b))),add('offset',160));
  br(le(next,len()),'record',[...p,next]);
  block('record',[...p,'next']);
  const phase=call(11,'data','work','offset','seq','phase');
  br(gt(phase,0),'loop',['data','out','work','next',add('seq',1),phase]);
  block('sealed',p);
  keep(eq('phase',31),p);
  put(0,sub('seq',1),'out');put(8,'phase','out');put(16,'offset','out');done(24);fail();
  }

  {
  fn(1,'Bounded end of one compact JSON value, including strings with escaped quotes. Zero is never a valid value offset.',{data:D,from:L});
  keep(and(gt('from',0),lt('from',len())),['data','from']);
  const first=by('from'),quoted=eq(first,34),nested=or(eq(first,123),eq(first,91));
  br(or(quoted,nested),'walk',['data',add('from',1),sel(nested,k(1),k(0)),sel(quoted,k(1),k(0))],'scalar',['data','from']);
  const p=['data','i','depth','string'];
  block('walk',p);keep(lt('i',len()),p);
  let b=by('i');
  br(eq('string',1),'quoted',[...p,cast(b,L)],'plain',[...p,cast(b,L)]);
  block('quoted',[...p,'byteval']);
  br(eq('byteval',34),'closed',['data',add('i',1),'depth'],'walk',['data',add('i',sel(eq('byteval',92),k(2),k(1))),'depth','string']);
  block('plain',[...p,'byteval']);
  const push=or(eq('byteval',123),eq('byteval',91)),pop=or(eq('byteval',125),eq('byteval',93));
  br(pop,'closed',['data',add('i',1),sub('depth',1)],'walk',['data',add('i',1),sel(push,add('depth',1),'depth'),sel(eq('byteval',34),k(1),k(0))]);
  block('closed',['data','j','depth']);br(eq('depth',0),'finish',['j'],'walk',['data','j','depth',k(0)]);
  block('scalar',['data','i']);br(lt('i',len()),'token',['data','i'],'finish',['i']);
  block('token',['data','i']);b=by('i');br(or(eq(b,44),eq(b,125),eq(b,93)),'finish',['i'],'scalar',['data',add('i',1)]);
  block('finish',['to']);done('to');fail();
  }

  {
  fn(2,'Exact member at the given object level. Reject repeated occurrences of the selected key.',{data:D,atkey:L,literal:L});
  keep(and(gt('atkey',0),lt('atkey',len())),['data','atkey','literal']);
  br(eq(by('atkey'),123),'each',['data',add('atkey',1),'literal',k(0)]);
  const p=['data','i','literal','chosen'];
  block('each',p);keep(lt('i',len()),p);
  br(eq(by('i'),34),'field',p);
  block('field',p);
  const stop=end('i'), match=call(3,'data','i','literal');
  br(and(gt(stop,'i'),lt(stop,len()),or(eq(match,0),eq('chosen',0))),'keyed',[...p,stop,match]);
  block('keyed',[...p,'stop','match']);
  let start=add('stop',1),valueend=end(start);
  br(and(eq(by('stop'),58),gt(valueend,start),lt(valueend,len())),'next',['data',valueend,'literal',sel(eq('match',start),start,'chosen')]);
  block('next',p);
  br(eq(by('i'),44),'each',['data',add('i',1),'literal','chosen'],'last',p);
  block('last',p);done(sel(eq(by('i'),125),'chosen',k(0)));fail();
  }

  {
  fn(4,'Locate the indexed element of a compact JSON array.',{data:D,base:L,index:L});
  keep(and(gt('base',0),lt('base',len())),['data','base','index']);
  br(eq(by('base'),91),'item',['data',add('base',1),'index']);
  const p=['data','i','index'];
  block('item',p);keep(lt('i',len()),p);keep(ne(by('i'),93),p);
  br(eq('index',0),'found',['i'],'skip',p);
  block('skip',p);let j=end('i');
  br(and(gt(j,'i'),lt(j,len())),'sep',['data',j,'index']);
  block('sep',p);br(eq(by('i'),44),'item',['data',add('i',1),sub('index',1)]);
  block('found',['startpos']);done('startpos');fail();
  }

  {
  fn(5,'Compare two complete pre-admitted JSON values byte for byte.',{data:D,a:L,b:L});
  let x=end('a'),y=end('b');
  br(and(gt(x,'a'),gt(y,'b'),eq(sub(x,'a'),sub(y,'b'))),'compare',['data','a','b',x]);
  const p=['data','i','j','stop'];
  block('compare',p);br(lt('i','stop'),'more',p,'match',[]);
  block('more',p);br(eq(by('i'),by('j')),'compare',['data',add('i',1),add('j',1),'stop']);
  block('match');done(1);fail();
  }



  {
  fn(6,'Compare the exact embedded JSON string with the domain bytes. The original encoding never contains literal controls.',{data:D,raw:L,stop:L,wire:L});
  jump('loop','data','raw','stop','wire');
  const p=['data','i','last','j'];
  block('loop',p);br(eq('i','last'),'finish',['j'],'more',p);
  block('more',p);keep(and(lt('i',len()),lt('j',len())),p);
  let byte=by('i');
  br(or(eq(byte,34),eq(byte,92)),'escape',p,'compare',p);
  block('escape',p);br(and(eq(by('j'),92),lt(add('j',1),len())),'compare',['data','i','last',add('j',1)]);
  block('compare',p);br(and(ge(by('i'),32),eq(by('j'),by('i'))),'loop',['data',add('i',1),'last',add('j',1)]);
  block('finish',['position']);done('position');fail();
  }

  {
  fn(7,'Correlation id is fixed by transcript order, never by an asserted route.',{data:D,atdigit:L,seq:L});
  const p=['data','atdigit','seq'];
  keep(and(gt('atdigit',0),lt(add('atdigit',1),len())),p);
  br(lt('seq',10),'ones',p,'tens',p);
  block('tens',p);
  br(eq(cast(by('atdigit'),L),add(math('seq',10,'div'),48)),'ones',['data',add('atdigit',1),math('seq',10,'rem')]);
  block('ones',p);done(sel(eq(cast(by('atdigit'),L),add('seq',48)),add('atdigit',1),k(0)));fail();
  }

  const off=(n)=>ld(add('record',n)),request=()=>add('record',160),admitted=()=>add(request(),off(0)),domain=()=>add(admitted(),off(8)),reply=()=>add(domain(),off(16)),last=()=>add(reply(),off(24));

  {
  fn(8,'Check the original tools/call bytes, HIAMSQ01 route, role, argument span and admitted copy.',{data:D,record:L,seq:L});
  const p=['data','record','seq'];
  keep(and(eq(off(32),k(word('HIAMSQ01'))),eq(off(40),2),eq(off(88),0),ge(off(8),2),ge(off(16),2),ge(off(24),2),gt(off(64),0),or(le(off(64),11),eq(off(64),16))),p);
  let a=mz(request(),prefix),b=call(3,'data',a,off(64)),u=mz(b,argtag),v=add(u,off(8)),i=mz(v,seqtag),j=call(7,'data',i,'seq'),stop=mz(j,'}');
  let ok=and(gt(a,0),gt(b,0),gt(u,0),gt(i,0),gt(j,0),eq(stop,admitted()),eq(sub(u,request()),off(72)),eq(off(8),off(80)),eq(sub(i,request()),off(48)),eq(sub(j,i),off(56)),eq(end(u),v),eq(end(admitted()),domain()),exact(u,admitted()));
  done(sel(ok,off(64),k(0)));fail();
  }

  {
  fn(9,'Both reply encodings and the error bit must refer to the same complete domain object.',{data:D,record:L,seq:L,phase:L});
  let a=mz(reply(),response),b=call(7,'data',a,'seq'),u=mz(b,content),v=call(6,'data',domain(),reply(),u);
  let i=call(3,'data',v,sel(eq('phase',26),k(id(body(true))),k(id(body(false))))),j=end(i);
  let ok=and(gt(a,0),gt(b,0),gt(u,0),gt(v,0),gt(i,0),gt(j,i),eq(end(domain()),reply()),exact(domain(),i),eq(mz(j,tail),last()));
  done(sel(ok,k(1),k(0)));
  }

  {
  fn(10,'Only the observed SDK handshake is accepted. Both synthetic route areas are empty.',{data:D,record:L,phase:L});
  let first=eq('phase',1),a=call(3,'data',request(),sel(first,k(id(init)),k(id(notif))));
  let valid=and(...[8,16,32,40,48,56,64,72,80,88,96,104,112,120,128,136,144,152].map(n=>eq(off(n),0)),eq(a,admitted()),sel(first,eq(mz(reply(),ack),last()),eq(off(24),0)));
  done(sel(valid,add('phase',1),k(0)));
  }

  {
  fn(11,'A phase advances only after transport and business checks pass. A zero result aborts the entire trace.',{data:D,work:M,record:L,seq:L,phase:L});
  const p=['data','work','record','seq','phase'];
  br(le('phase',2),'handshake',['data','record','phase'],'tool',p);
  block('handshake',['data','record','phase']);done(call(10,'data','record','phase'));
  block('tool',p);let role=call(8,'data','record','seq');
  br(and(gt(role,0),gt(call(15,'data',domain(),add('record',96)),0)),'response',[...p,role]);
  block('response',[...p,'role']);
  br(gt(call(9,'data','record','seq','phase'),0),'domain',['data','work',admitted(),domain(),'phase','role']);
  const d=['data','work','args','payload','phase','role'];
  block('domain',d);
  const status=field('payload','status'),ver=field('payload','contract_version'),requestid=field('payload','request_id'),rejected=eq('phase',26);
  let ok=and(is(ver,'"hepta.hia.agent-native.v1"'),is(requestid,'"r-'),eq(end(requestid),add(requestid,68)),sel(rejected,is(status,'"rejected"'),is(status,'"completed"')),or(eq('phase',3),is(field('args','catalog_sha256'),'"'+catalog+'"')));
  let result=sel(rejected,field('payload','error'),field('payload','result'));
  br(and(ok,gt(result,0),eq(sel(rejected,field('payload','result'),field('payload','error')),0)),'payloadOk',['data','work','args',result,'phase','role']);
  block('payloadOk',['data','work','args','result','phase','role']);done(call(14,'data','work','args','result','phase','role'));fail();
  }


  const check=(at,v)=>gt(call(12,'data',at,id(JSON.stringify(v))),0),loadslot=s=>ld(slot(s),'work');

  {
  fn(12,'A scalar comparison also checks the end of the entire value.',{data:D,atvalue:L,token:L});
  let after=call(3,'data','atvalue','token');
  done(sel(and(gt(after,'atvalue'),eq(end('atvalue'),after)),k(1),k(0)));
  }

  {
  fn(13,'Every page must follow the exact prior cursor, repeat the issued artifact and stay in the read phase until null.',{data:D,work:M,args:L,result:L,phase:L,artifact:L});
  const p=['data','work','args','result','phase','artifact'];
  let prior=loadslot('cursor'),cur=field('args','cursor'),next=field('result','next_cursor');
  let valid=and(exact(field('args','artifact'),'artifact'),exact(field('result','artifact'),'artifact'),check(field('args','max_bytes'),65536),gt(next,0),sel(eq(prior,0),eq(cur,0),exact(cur,prior)));
  br(valid,'page',['data','work','phase',next]);
  block('page',['data','work','phase','cursor']);
  let lastpage=check('cursor',null);
  put(slot('cursor'),sel(lastpage,k(0),'cursor'));
  done(sel(lastpage,add('phase',1),'phase'));fail();
  }
  // Phase numbers are one-based. Exchanges 1 and 2 are initialization.
  // Dispatch role 16 is the twelfth public tool in this catalog.
  const roles=[0,0,0,1,3,2,2,2,4,2,6,2,2,2,4,2,6,5,3,7,7,8,8,7,9,10,10,11,3,3,16];
  const comments=['','','','Discover the pinned catalog','Manifest pages','Baseline cost policy','Baseline workload','Baseline objective','First frozen context','Baseline source','Baseline import','Revised cost policy','Revised workload','Revised objective','Second frozen context','Replacement source','Replacement import','Inspect baseline','Inspection pages','Baseline admission','Prove new program against original','Baseline build','Replacement build','Encoding evidence','Exhaustive evaluation','Conditional adoption','Reject stale update','Rollback without reversing history','Measurement pages','Full cost pages','Final observation has no authority'];

  {
  fn(14,'Closed script order, with a loop at each of four artifact reads.',{data:D,work:M,args:L,result:L,phase:L,role:L});
  const p=['data','work','args','result','phase','role'];
  for(let i=3;i<=30;i++){
    let r=roles[i];
    c(i+' '+(r===16?tool[11]:tool[r-1])+' - '+comments[i]);
    br(and(eq('phase',i),eq('role',r)),'stage'+i,p.slice(0,4),'next'+i,p);
    block('stage'+i,p.slice(0,4));done(call(13+i,'data','work','args','result'));block('next'+i,p);
  }
  done(0);
  }

  {
  fn(15,'Bind the observed response to the independently recomputed canonical request digest supplied in the frame.',{data:D,payload:L,digest:L});
  const r=field('payload','request_id');
  br(and(gt(r,0),eq(end(r),add(r,68))),'bound',['data',add(r,3),'digest']);
  block('bound',['data','begin','digest']);done(sel(and(...[0,8,16,24,32,40,48,56].map(j=>eq(ld(add('begin',j)),ld(add('digest',j))))),k(1),k(0)));fail();
  }
  // These four phases may consume multiple pages before advancing.
  const reads={4:'manifest',18:'inspection',28:'measurements',29:'ledger'};
  // Issued artifact references and proof receipts are offsets into the
  // original immutable transcript. No second copy may change the binding.
  const issues={5:'initialCost',6:'initialWorkload',7:'initialObjective',9:'originalSource',11:'newCost',12:'newWorkload',13:'newObjective',15:'newSource'};
  for(let i=3;i<=30;i++){
    fn(i+13,'Phase '+i+' - '+comments[i],{data:D,work:M,args:L,result:L});
    const valid=[];
    const path=(root,items)=>items.reduce((x,key)=>typeof key==='number'?call(4,'data',x,key):field(x,key),root);
    const a=(...keys)=>path('args',keys),r=(...keys)=>path('result',keys);
    const ensure=(x,v)=>{c('Require '+JSON.stringify(v));valid.push(check(x,v))};
    const arg=(key,v)=>ensure(a(key),v),res=(key,v)=>ensure(r(key),v);
    const save=(key,x)=>{c('Remember '+key+' at scratch byte '+slot(key));valid.push(gt(x,0));put(slot(key),x)};
    const match=(key,x)=>{c('Match '+key+' from scratch byte '+slot(key));valid.push(exact(loadslot(key),x))};
    const same=(x,y)=>valid.push(exact(x,y));
    const ref=(name,x)=>{save(name,x);let sha=field(x,'sha256');valid.push(and(gt(field(x,'id'),0),gt(field(x,'uri'),0),gt(sha,0),eq(end(sha),add(sha,66))))};
  
    const arity=(x,n)=>{let item=call(4,'data',x,n-1);valid.push(and(gt(item,0),eq(add(end(item),1),end(x))))};
    const batchProof=()=>{let receipts=a('verification_receipts');match('rewriteProof',call(4,'data',receipts,0));match('encodingProof',call(4,'data',receipts,1));arity(receipts,2)};
    const slotVersion=(v,g,epoch)=>{ensure(field(v,'generation'),String(g));ensure(field(v,'epoch'),String(epoch))};
    if(reads[i]){done(call(13,'data','work','args','result',i,loadslot(reads[i])));continue}
    if([16,17,19,20,21,22,23,24,25,26,27].includes(i))match('context',a('context'));
    if([25,26,27,30].includes(i))arg('target_slot','protocol');
    if([25,27,30].includes(i))res('target_slot','protocol');
    if(i===3){arg('section','manifest');res('catalog_sha256',catalog);ref('manifest',r('manifest'))}
    if(issues[i]){ref(issues[i],r('artifact'));res('content_admitted_as_program',false);res('execution_authority_granted',false);ensure(a('source','kind'),'utf8')}
    if(i===8||i===14){
      const v=i===8?'initial':'new';
      match(v+'Cost',a('budget','cost_policy'));match(v+'Workload',a('workload'));match(v+'Objective',a('objective'));
      if(i===8)arg('baseline_program',null);else match('baseline',a('baseline_program'));
      save(i===8?'originalContext':'context',r('context'));res('context_is_execution_authority',false);res('resource_reservation_held',false);
      if(i===14)valid.push(eq(call(5,'data',loadslot('originalContext'),r('context')),0));
    }
    if(i===10||i===16){
      if(i===10)match('originalContext',a('context'));
      ensure(a('change','kind'),'import');ensure(a('change','format'),'hia-asm.v2');
      match(i===10?'originalSource':'newSource',a('change','source'));ref(i===10?'baseline':'rewrite',r('candidate'));
      res('core_admitted',true);res('behavior_equivalence_proved',false);res('adopted',false);
    }
    if(i===17){arg('view','summary');match('baseline',a('program'));match('baseline',r('program'));ref('inspection',r('view_artifact'))}
    if([19,20,21,22,23].includes(i)){
      const v=[19,21].includes(i)?'baseline':'rewrite';match(v,a('candidate'));match(v,r('candidate'));res('adopted',false);
      if([19,20,23].includes(i)){
        let claims=({19:['core_admission'],20:['core_admission','behavior_equivalence'],23:['encoding_check']})[i];
        if(i===20)match('baseline',a('base_program'));else arg('base_program',null);
        ensure(a('subject','kind'),i===23?'native_artifact':'core');
        arity(a('claims'),claims.length);arity(r('checks'),claims.length);
        for(let [j,claim] of claims.entries()){ensure(a('claims',j),claim);ensure(r('checks',j,'claim'),claim);ensure(r('checks',j,'status'),'proved');ensure(r('checks',j,'global_safety_proved'),false);ensure(r('checks',j,'execution_authority_granted'),false)}
        ref(i===23?'encodingProof':v+'Proof',r('verification_receipt'));
        if(i===23){match('rewriteImage',a('subject','native_artifact'));match('rewriteBuild',a('subject','build_receipt'));match('rewriteImage',r('subject','native_artifact'));match('rewriteBuild',r('subject','build_receipt'))}
      }else{
        match(v+'Proof',a('verification_receipts',0));arity(a('verification_receipts'),1);
        arg('output_kind','shared');ensure(a('codegen','kind'),'canonical');
        ref(v+'Image',r('native_artifact'));ref(v+'Build',r('build_receipt'));
        if(i===22)valid.push(eq(call(5,'data',field(loadslot('baselineImage'),'sha256'),r('native_artifact','sha256')),0));
      }
    }
    if(i===24){
      for(let [v,key] of [['baseline','baseline_artifact'],['rewrite','candidate_artifact']]){match(v+'Image',a(key));match(v+'Image',r(key))}
      match('rewriteBuild',a('build_receipt'));batchProof();ref('evaluation',r('evaluation_receipt'));ref('measurements',r('measurements'));ref('ledger',r('full_cost_ledger'));
      res('report_complete',true);res('planned_workload_complete',true);res('termination_confirmed',true);res('outcome','improved');res('adopted',false);
    }
    if(i===25||i===26){
      match('evaluation',a('evaluation_receipt'));match('rewriteImage',a('candidate_artifact'));batchProof();slotVersion(a('expected_current'),0,0);
      if(i===25){save('adoptionKey',a('request_key'));match('rewriteImage',r('active_artifact'));slotVersion(r('previous'),0,0);slotVersion(r('current'),1,1);res('future_calls_only',true);ref('adoption',r('adoption_receipt'))}
      else{valid.push(eq(call(5,'data',loadslot('adoptionKey'),a('request_key')),0));res('code','E_HIA_GENERATION_STALE');res('phase','adoption');res('retry_action','refresh_context');ref('staleDetails',r('details_artifact'))}
    }
    if(i===27){
      slotVersion(a('expected_current'),1,1);arg('retained_generation','0');slotVersion(r('previous'),1,1);slotVersion(r('current'),0,2);
      match('baselineImage',r('active_artifact'));res('future_calls_only',true);res('past_effects_reversed',false);ref('rollback',r('rollback_receipt'));
    }
    if(i===30){
      res('catalog_sha256',catalog);same(a('request_key'),r('request_key'));res('present',true);slotVersion(r('current'),0,2);match('baselineImage',r('active_artifact'));
      same(r('context'),field(loadslot('context'),'id'));res('in_flight_leases',0);res('snapshot_is_adoption_authority',false);ensure(r('native_observation','execution_authority_granted'),false);ensure(r('native_observation','is_formal_proof'),false);
    }
    done(sel(and(...valid),k(i+1),k(0)));
  }


  const walk=(x,...keys)=>keys.reduce((v,key)=>field(v,key),x);
  const verify=(x,key,value)=>check(field(x,key),value);
  const numbers=(x,s=0)=>call(76,'data',x,s);
  const list=(x,key)=>call(4,'data',field(x,key),0);
  const arrays=['cases','observations','originalVM','rewriteVM','originalNative','rewriteNative'];
  const scratch=(key)=>slot('rows_'+key),row=key=>ld(scratch(key),'work');

  {
  fn(75,'HIADOC01 contains six LE lengths and six original JSON bodies. Verify the complete measured u8 evidence.',{data:D,out:M,work:M});
  const p=['data','out','work'];
  keep(ge(len(),56),p);
  let offsets=[8,16,24,32,40,48];
  keep(and(...offsets.map(i=>le(ld(i),8388608))),p);
  let atbody=k(56),links=[];
  for(let i of offsets){
    let after=add(atbody,ld(i));
    links.push(and(gt(after,atbody),eq(end(atbody),after)));
    put(320+i,atbody);
    atbody=after;
  }
  keep(and(...links,eq(atbody,len())),p);
  keep(gt(call(77,'data','work'),0),p);
  keep(gt(call(78,'data','work'),0),p);
  keep(gt(call(79,'data','work'),0),p);
  put(0,k(256),'out');put(8,ld(400,'work'),'out');put(16,ld(408,'work'),'out');done(24);fail();
  }

  {
  fn(76,'Unsigned canonical decimal with at most nine digits. The error sentinel is outside all valid ranges.',{data:D,base:L,quoted:L});
  const p=['data','base','quoted'];
  let stop=end('base');
  br(and(gt('base',0),gt(stop,add(add('base','quoted'),'quoted')),le(stop,add(add(add('base','quoted'),'quoted'),9))),'digits',['data','base','quoted',stop]);
  block('digits',[...p,'stop']);
  let begin=add('base','quoted'),last=sub('stop','quoted');
  let framed=or(eq('quoted',0),and(eq(by('base'),34),eq(by(sub('stop',1)),34)));
  let normalized=or(ne(by(begin),48),eq(add(begin,1),last));
  br(and(framed,normalized),'more',['data',begin,last,k(0)]);
  const q=['data','i','last','value'];
  block('more',q);br(eq('i','last'),'finish',['value'],'digit',q);
  block('digit',q);
  let b=by('i');
  br(and(ge(b,48),le(b,57)),'more',['data',add('i',1),'last',add(math('value',10,'mul'),sub(cast(b,L),48))]);
  block('finish',['result']);done('result');block('refuse');done(1000000000);
  }

  {
  fn(77,'Bind evaluation, workload, context and artifact references. Check the file-size improvement and incomplete economic claims.',{data:D,work:M});
  let m=ld(328,'work'),ledger=ld(336,'work'),cases=ld(344,'work'),evaluation=ld(352,'work'),context=ld(360,'work'),objective=ld(368,'work');
  let valid=[];
  for(let [obj,profile]of [[m,'measurements'],[ledger,'cost-ledger'],[cases,'workload'],[objective,'objective']])valid.push(verify(obj,'schema','hepta.hia.agent.'+profile+'.v1'));
  for(let name of ['context','baseline_artifact','candidate_artifact'])valid.push(exact(field(m,name),field(evaluation,name)));
  for(let name of ['workload','objective'])valid.push(exact(field(m,name),field(context,name)));
  valid.push(exact(field(ledger,'context'),field(evaluation,'context')));
  for(let [name,v]of Object.entries({metric:'artifact_bytes',outcome:'improved',planned_cases:256,planned_workload_complete:true,universal_equivalence_or_native_refinement_proved:false}))valid.push(verify(m,name,v));
  for(let [name,v]of Object.entries({entries_truncated:false,external_costs_complete:false,full_search_cost_complete:false,net_optimization_benefit_proved:false,adoption_wall_ns:null,failed_attempts_retained:true}))valid.push(verify(ledger,name,v));
  valid.push(verify(cases,'warmup_iterations',0),verify(cases,'repetitions',1),verify(objective,'metric','artifact_bytes'));
  let before=numbers(field(m,'baseline_value'),1),after=numbers(field(m,'candidate_value'),1);
  valid.push(le(before,67108864),gt(before,after),gt(after,0));
  put(400,before);put(408,after);
  done(sel(and(...valid),k(1),k(0)));
  }

  {
  fn(78,'Open the six ordered arrays for the workload, observations and both pairs of execution reports.',{data:D,work:M});
  let m=ld(328,'work'),workload=ld(344,'work');
  let positions=[list(workload,'cases'),list(m,'observations')];
  let valid=[];
  for(let kind of ['reference_runs','native_runs']){
    let reports=field(m,kind);
    for(let image of ['baseline','candidate']){
      let result=field(reports,image);
      if(kind==='native_runs')result=field(result,'normal');
      let report=field(result,'report');
      valid.push(verify(result,'status','returned'));
      valid.push(verify(report,'complete',true));
      if(kind==='native_runs')valid.push(verify(report,'completed_cases',256),exact(field(report,'artifact_sha256'),walk(m,image+'_artifact','sha256')));
      positions.push(list(report,'observations'));
    }
  }
  for(let [i,p]of positions.entries()){valid.push(gt(p,0));put(scratch(arrays[i]),p)}
  done(sel(and(...valid),k(1),k(0)));
  }

  {
  fn(79,'Walk in lockstep. Every array must have exactly 256 complete rows in index order.',{data:D,work:M});
  jump('loop','data','work',k(0));
  const p=['data','work','index'];
  block('loop',p);
  br(eq('index',256),'done',[],'cell',p);
  block('cell',p);
  keep(gt(call(80,'data','work','index'),0),p);
  let advances=[];
  for(let key of arrays){
    const next=end(row(key));
    advances.push(gt(call(81,'data',next,'index'),0));
    put(scratch(key),add(next,1));
  }
  br(and(...advances),'loop',['data','work',add('index',1)]);
  block('done');done(1);fail();
  }

  {
  fn(80,'Compute the expected wrapping result from the index. Compare all four actual reports and their recorded copies.',{data:D,work:M,index:L});
  let c=row('cases'),m=row('observations'),valid=[eq(numbers(field(m,'index')),'index')];
  for(let object of [c,m]){
    valid.push(verify(object,'function','transform'),gt(call(82,'data',field(object,'arguments'),'index'),0));
  }
  const expected=math(add('index',7),256,'rem');
  valid.push(gt(call(83,'data',field(c,'expected'),expected),0));
  for(let [j,key]of ['baseline_vm','candidate_vm','baseline_native','candidate_native'].entries()){
    let result=field(m,key);
    valid.push(exact(result,row(arrays[2+j])),gt(call(83,'data',result,expected),0));
    if(j>=2)valid.push(verify(result,'mismatch',false));
  }
  done(sel(and(...valid),k(1),k(0)));
  }

  {
  fn(81,'Check a row delimiter before advancing to the next entry.',{data:D,atbyte:L,index:L});
  keep(and(gt('atbyte',0),lt('atbyte',len())),['data','atbyte','index']);
  let expected=sel(eq('index',255),k(93,Y),k(44,Y));
  done(sel(eq(by('atbyte'),expected),k(1),k(0)));fail();
  }

  {
  fn(82,'A scalar argument or return must contain exactly one unsigned byte.',{data:D,array:L,expected:L});
  let first=call(4,'data','array',0);
  done(sel(and(gt(first,0),eq(add(end(first),1),end('array')),eq(numbers(first),'expected')),k(1),k(0)));
  }

  {
  fn(83,'A return is successful only with a matching scalar payload.',{data:D,object:L,expected:L});
  done(sel(and(verify('object','status','returned'),gt(call(82,'data',field('object','values'),'expected'),0)),k(1),k(0)));
  }



  {
  fn(85,'Match up to four literal words in one checked span. Zero cannot start the next segment.',{data:D,base:L,width:L,a:L,b:L,c:L,d:L});
  let p=['data','base','width','a','b','c','d'];
  keep(and(gt('base',0),le(add('base','width'),len())),p);
  let checks=[];
  for(let [i,key] of ['a','b','c','d'].entries()){
    const n=i*8;
    let span=sel(gt('width',n),sub('width',n),k(0));
    checks.push(eq(call(86,'data',add('base',n),span),key));
  }
  done(sel(and(...checks),add('base','width'),k(0)));fail();
  }

  {
  fn(86,'Load a full little-endian word or a zero-padded tail without reading past its span.',{data:D,base:L,width:L});
  br(ge('width',8),'word',['data','base'],'tail',['data','base','width',k(0)]);
  block('word',['data','base']);done(ld('base'));
  const p=['data','base','width','value'];
  block('tail',p);br(eq('width',0),'done',['value'],'next',p);
  block('next',p);
  let remaining=sub('width',1),byte=cast(by(add('base',remaining)),L),value=add(math('value',256,'mul'),byte);
  jump('tail','data','base',remaining,value);
  block('done',['result']);done('result');
  }


  {
  fn(3,'Compare a named literal, including fields, punctuation and tool names. Every load lies within the tested bytes.',{data:D,pos:L,token:L});
  let i=0;
  const p=['data','pos','token'];
  keep(gt('pos',0),p);
  for(const s of lit){
    ++i;
    if(i>1 && (i-1)%12===0){
      const n=43+(i-1)/12;
      done(call(n,'data','pos','token'));
      fail();
      fn(n,'Continue exact literals at '+i,{data:D,pos:L,token:L});
      keep(gt('pos',0),p);
    }
    if(i>=12&&i<=15)continue;
    c('Literal '+i+' '+JSON.stringify(s));
    br(eq('token',i),'check'+i,['data','pos'],'next'+i,p);
    block('check'+i,['data','pos']);

    let pos=at('pos');
    for(let x=0;x<s.length;x+=32){
      const segment=s.slice(x,x+32),chunks=[];
      for(let y=0;y<segment.length;y+=8)chunks.push(k(word(segment.slice(y,y+8))));
      if(chunks.length<4){const zero=k(0);while(chunks.length<4)chunks.push(zero)}
      pos=call(85,'data',pos,segment.length,...chunks);
    }
    done(pos);
    block('next'+i,p);
  }
  done(0);fail();
  }
  lines.push('end');
  // The assembler sees functions in numerical order.
  let source=lines.join('\n')+'\n';
  let top=source.slice(0,source.indexOf('\nfn '));
  let fns=source.slice(top.length+1).trim().split('\nend').filter(z=>z.trim()).map(x=>x.trim()).sort((a,b)=>Number(a.match(/fn f(\d+)/)[1])-Number(b.match(/fn f(\d+)/)[1]));
  return {source:top+'\n'+fns.join('\nend\n')+'\nend\n',lit,slots:[...slots],tool,init,ack,notif,catalog};
}

if (process.argv.length !== 3) throw Error('supply HEPTA_ROOT');
const bytes = readFileSync(join(process.argv[2], 'docs', 'HIA_AGENT_NATIVE_TOOL_CATALOG.json'));
const expected = 'e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9';
if (createHash('sha256').update(bytes).digest('hex') !== expected) throw Error('changed tool catalog');
const built = render(bytes.toString('utf8'));
if (built.slots.length * 8 > 320 || built.catalog !== expected) throw Error('inconsistent layout');
process.stdout.write(built.source);
