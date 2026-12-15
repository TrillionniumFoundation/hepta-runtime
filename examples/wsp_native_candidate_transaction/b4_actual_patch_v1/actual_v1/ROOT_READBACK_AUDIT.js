function audit(pub,priv,textHash,bytesHash,decode){
 let checks=0;const need=(x,m)=>{checks++;if(!x)throw Error(m);};
 const same=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256;
 const data={};
 for(const f of pub.files)need(same(textHash(f.content),f),"public "+f.path);
 for(const f of priv.files){if(f.data_base64){const b=decode(f.data_base64);need(same(bytesHash(b),f),"private "+f.path);data[f.path.split("/").pop()]=b;}else{need(f.retained_archive.sha256==="adbf47640c0dd22aa46edc92ea9fa848d2e0283f655c543101dae47fdcca1f09","archive alias");}}
 const a=data["PARENT_HEAD.bin"],b=data["TARGET_HEAD.bin"],o=data["ACTUAL_EDITED_HEAD.bin"],r=data["ACTUAL_RESTORED_HEAD.bin"];
 need([a,b,o,r].every(x=>x.length===1568),"head extents");
 const word=(v,i)=>{let q=0n;for(let j=7;j>=0;j--)q=(q<<8n)|BigInt(v[8*i+j]);return q;};
 const changed=[];for(let i=0;i<196;i++){need(word(o,i)===word(b,i),"forward word "+i);need(word(r,i)===word(a,i),"inverse word "+i);if(word(a,i)!==word(b,i))changed.push(i);}
 need(JSON.stringify(changed)==="[97]","one exact support");
 need(word(a,97)===0x3f3df10827f44bfen&&word(b,97)===0xbf8f1077bec05da0n,"bound values");
 for(const [name,oldv,newv] of [["FORWARD_PATCH.bin",word(a,97),word(b,97)],["INVERSE_PATCH.bin",word(b,97),word(a,97)]]){
  const p=data[name];need(p.length===24&&word(p,0)===97n&&word(p,1)===oldv&&word(p,2)===newv,"exact "+name);
 }
 const get=n=>JSON.parse(pub.files.find(f=>f.path===n).content);
 const result=get("evidence/RESULTS.json"),complete=get("evidence/COMPLETE.json"),owner=get("owner/OWNER_RESULT.json");
 need(result.status==="PASS_EXACT_EDIT_AND_INVERSE"&&result.native_calls===2&&result.controller_transitions===0,"native count");
 need(complete.result.sha256===textHash(pub.files.find(f=>f.path==="evidence/RESULTS.json").content).sha256,"COMPLETE");
 need(owner.status==="CHILD_SUCCEEDED"&&owner.reaped===true&&owner.exit_code===0,"owner");
 need(pub.files.length===15&&priv.files.length===8,"23 original roles");
 return {status:"PASS_INDEPENDENT_RETAINED_BYTES",checks,physical_word_comparisons:392,changed_indices:changed,original_roles:23,native_calls_from_original:2,new_native_calls:0,new_forward:0,new_DP:0,scope:"independent original byte/word/patch audit; full canonical and gzip proof remain producer checks with exact retained aliases"};
}