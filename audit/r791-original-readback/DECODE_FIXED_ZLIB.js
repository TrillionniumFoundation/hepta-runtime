return function inflateFixedZlib(input, expectedBytes, maximumBytes=64*1024*1024) {
  function require(ok, message) { if (!ok) throw new Error(message); }
  require(input instanceof Uint8Array, "compressed input must be bytes");
  require(Number.isSafeInteger(expectedBytes) && Number.isSafeInteger(maximumBytes)
    && expectedBytes >= 0 && expectedBytes <= maximumBytes && maximumBytes <= 64*1024*1024,
    "explicit decoded byte bound");
  require(input.length >= 6 && input.length <= 64*1024*1024, "compressed input bound");
  const cmf=input[0], flg=input[1], end=input.length-4;
  require((cmf&15)===8 && (cmf>>>4)<=7 && ((cmf<<8)|flg)%31===0 && !(flg&32), "zlib header");
  const window=1<<((cmf>>>4)+8), out=new Uint8Array(expectedBytes);
  let pos=2, buffer=0, available=0, written=0, blocks=0;
  function bits(n) {
    while(available<n) {
      require(pos<end,"truncated deflate stream");
      buffer |= input[pos++] << available; available+=8;
    }
    const value=buffer & ((1<<n)-1);
    buffer>>>=n; available-=n; return value;
  }
  function table(lengths) {
    const counts=new Uint16Array(16), next=new Uint16Array(16), maps=Array.from({length:16},()=>new Map());
    for (const n of lengths) { require(Number.isInteger(n)&&n>=0&&n<=15,"Huffman length"); if(n)counts[n]++; }
    let code=0;
    for(let n=1;n<=15;n++) { code=(code+counts[n-1])*2; require(code+counts[n]<=1<<n,"oversubscribed Huffman table"); next[n]=code; }
    for(let symbol=0;symbol<lengths.length;symbol++) {
      const n=lengths[symbol]; if(!n)continue;
      let c=next[n]++, reversed=0;
      for(let i=0;i<n;i++){reversed=(reversed<<1)|(c&1);c>>>=1;}
      maps[n].set(reversed,symbol);
    }
    return maps;
  }
  const lengths=Array.from({length:288},(_,s)=>s<144?8:s<256?9:s<280?7:8);
  const literals=table(lengths), distances=table(Array(32).fill(5));
  function symbol(maps) {
    let value=0;
    for(let n=1;n<=15;n++) {
      value|=bits(1)<<(n-1);
      const s=maps[n].get(value);
      if(s!==undefined)return s;
    }
    throw new Error("invalid Huffman code");
  }
  const lengthBase=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
  const lengthBits=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
  const distanceBase=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
  const distanceBits=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
  let last;
  do {
    require(++blocks<=1048576,"deflate block bound");
    last=bits(1); const kind=bits(2);
    if(kind===0) {
      buffer=0; available=0;
      require(pos+4<=end,"stored header truncation");
      const size=input[pos]|input[pos+1]<<8, inverse=input[pos+2]|input[pos+3]<<8;pos+=4;
      require((size^inverse)===65535 && pos+size<=end && written+size<=expectedBytes,"stored block bound");
      out.set(input.subarray(pos,pos+size),written);pos+=size;written+=size;
    } else {
      require(kind===1,"only declared Z_FIXED/stored blocks admitted");
      for(;;) {
        const s=symbol(literals);
        if(s<256) {require(written<expectedBytes,"literal exceeds decoded bound");out[written++]=s;}
        else if(s===256)break;
        else {
          require(s>=257&&s<=285,"reserved length code");
          const k=s-257, count=lengthBase[k]+bits(lengthBits[k]), d=symbol(distances);
          require(d<30,"reserved distance code");
          const distance=distanceBase[d]+bits(distanceBits[d]);
          require(distance<=written&&distance<=window&&written+count<=expectedBytes,"back reference bound");
          for(let i=0;i<count;i++){out[written]=out[written-distance];written++;}
        }
      }
    }
  } while(!last);
  require(written===expectedBytes && pos===end && available<8,"exact stream termination");
  let a=1,b=0;
  for(let base=0;base<out.length;base+=5552) {
    const stop=Math.min(out.length,base+5552);
    for(let i=base;i<stop;i++){a+=out[i];b+=a;}
    a%=65521;b%=65521;
  }
  const actual=((b<<16)|a)>>>0;
  const expected=((input[end]<<24)|(input[end+1]<<16)|(input[end+2]<<8)|input[end+3])>>>0;
  require(actual===expected,"Adler32 mismatch");
  return out;
};