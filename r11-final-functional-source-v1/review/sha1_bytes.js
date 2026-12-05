function sha1Binary(s){
 for(let i=0;i<s.length;i++)if(s.charCodeAt(i)>255)throw Error("non-byte SHA1");
 const words=[],bit=s.length*8;
 for(let i=0;i<s.length;i++)words[i>>>2]=(words[i>>>2]||0)|(s.charCodeAt(i)<<(24-(i%4)*8));
 words[s.length>>>2]=(words[s.length>>>2]||0)|(0x80<<(24-(s.length%4)*8));
 const n=((s.length+9+63)>>>6)*16;words[n-2]=Math.floor(bit/4294967296);words[n-1]=bit>>>0;
 let h0=0x67452301,h1=0xefcdab89,h2=0x98badcfe,h3=0x10325476,h4=0xc3d2e1f0;
 const rol=(x,n)=>((x<<n)|(x>>>(32-n)));
 for(let i=0;i<n;i+=16){const w=new Array(80);for(let j=0;j<16;j++)w[j]=words[i+j]|0;for(let j=16;j<80;j++)w[j]=rol(w[j-3]^w[j-8]^w[j-14]^w[j-16],1);
 let a=h0,b=h1,c=h2,d=h3,e=h4;
 for(let j=0;j<80;j++){let f,k;if(j<20){f=(b&c)|((~b)&d);k=0x5a827999;}else if(j<40){f=b^c^d;k=0x6ed9eba1;}else if(j<60){f=(b&c)|(b&d)|(c&d);k=0x8f1bbcdc;}else{f=b^c^d;k=0xca62c1d6;}
 const t=(rol(a,5)+f+e+k+w[j])|0;e=d;d=c;c=rol(b,30);b=a;a=t;}
 h0=(h0+a)|0;h1=(h1+b)|0;h2=(h2+c)|0;h3=(h3+d)|0;h4=(h4+e)|0;}
 return [h0,h1,h2,h3,h4].map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");
}
