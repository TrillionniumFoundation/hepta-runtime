function verifyColdOriginalBytes(bytes, inventory, sha256) {
  const assert=(v,m)=>{if(!v)throw Error(m)};
  const crcTable=Array.from({length:256},(_,n)=>{for(let j=0;j<8;j++)n=(n&1)?(0xedb88320^(n>>>1)):(n>>>1);return n>>>0});
  const crc=s=>{let n=0xffffffff;for(let i=0;i<s.length;i++)n=(crcTable[(n^s.charCodeAt(i))&255]^(n>>>8))>>>0;return (n^0xffffffff)>>>0};
  const u16=(s,o)=>s.charCodeAt(o)|(s.charCodeAt(o+1)<<8);
  const u32=(s,o)=>(s.charCodeAt(o)|(s.charCodeAt(o+1)<<8)|(s.charCodeAt(o+2)<<16)|(s.charCodeAt(o+3)<<24))>>>0;
  for(const item of inventory){
    const key=item.kind+"/"+item.name;assert(typeof bytes[key]==="string",key+": missing");
    assert(bytes[key].length===item.bytes,key+": size");assert(sha256(bytes[key])===item.sha256,key+": SHA256");
  }
  function zip(key, prefix, expectedCount, requireStored){
    const data=bytes[key];let eocd=-1;
    for(let p=data.length-22;p>=Math.max(0,data.length-65557);p--)if(u32(data,p)===0x06054b50 && p+22+u16(data,p+20)===data.length){eocd=p;break}
    assert(eocd>=0,key+": EOCD");
    assert(u16(data,eocd+4)===0&&u16(data,eocd+6)===0,key+": split");
    const count=u16(data,eocd+10),cdsize=u32(data,eocd+12),start=u32(data,eocd+16);
    assert(u16(data,eocd+8)===count&&count===expectedCount,key+": count");
    assert(start+cdsize===eocd,key+": central bound");
    let p=start;const seen=new Set(), entries=[];let literal=0;
    for(let i=0;i<count;i++){
      assert(u32(data,p)===0x02014b50,key+": central signature");
      const flags=u16(data,p+8),method=u16(data,p+10),crcExpected=u32(data,p+16),comp=u32(data,p+20),size=u32(data,p+24);
      const nl=u16(data,p+28),el=u16(data,p+30),cl=u16(data,p+32),lo=u32(data,p+42);
      const name=data.slice(p+46,p+46+nl);
      assert(!seen.has(name)&&name&&!name.startsWith("/")&&!name.split("/").includes(".."),key+": unsafe name");seen.add(name);
      assert((flags&1)===0&&u16(data,p+34)===0,key+": encrypted/split");
      assert(method===0||(!requireStored&&method===8),key+": unsupported compression");
      const original=bytes[prefix+"/"+name];assert(typeof original==="string",name+": no recovered payload");
      assert(original.length===size&&crc(original)===crcExpected,name+": CRC/size");
      assert(u32(data,lo)===0x04034b50&&u16(data,lo+8)===method&&u16(data,lo+6)===flags,name+": local header");
      const lnl=u16(data,lo+26),lel=u16(data,lo+28),body=lo+30+lnl+lel;
      assert(data.slice(lo+30,lo+30+lnl)===name&&body+comp<=start,name+": local body");
      if(method===0){assert(comp===size&&data.slice(body,body+comp)===original,name+": stored literal mismatch");literal++}
      entries.push({name,bytes:size,compressed_bytes:comp,compression_method:method,crc32:crcExpected.toString(16).padStart(8,"0"),sha256:sha256(original),stored_literal_verified:method===0});
      p+=46+nl+el+cl;
    }
    assert(p===eocd,key+": central exact end");
    assert(Object.keys(bytes).filter(x=>x.startsWith(prefix+"/")).length===count,key+": recovered member coverage");
    return {key,bytes:data.length,sha256:sha256(data),members:count,literal_members:literal,entries};
  }
  return {schema:"hepta-v8-independent-cold-archive-byte-readback-v1",complete:true,objects_sha256_verified:inventory.length,
    outer:zip("archive/ORIGINAL.zip","outer",18,false),inner:zip("outer/CONTROL_RESULTS.zip","inner",112,true),
    scope:"V8 independently verifies whole SHA256, ZIP central/local metadata, recovered member CRC/size/SHA, and literal bytes of every STORED member. Outer DEFLATE payloads were decompressed and fully CRC/SHA verified by the separately frozen official read-only Python reader; V8 does not claim to inflate DEFLATE.",
    new_runtime_calls:0,new_controls:0,new_model_calls:0,new_DP_calls:0};
}
