// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
// Public integer/rational downstream oracle. It performs no exp evaluation.
export function generate(referenceText) {
  const SIGN = 1n << 63n, MASK = SIGN - 1n, FRAC = (1n << 52n) - 1n;
  const gcd = (a,b) => { a=a<0n?-a:a; while(b){const r=a%b;a=b;b=r;} return a; };
  const rational = (n,d=1n) => { if(d<=0n)throw Error("positive denominator"); const g=gcd(n,d);return {n:n/g,d:d/g}; };
  const add = (a,b) => rational(a.n*b.d+b.n*a.d,a.d*b.d);
  const sub = (a,b) => rational(a.n*b.d-b.n*a.d,a.d*b.d);
  const mul = (a,b) => rational(a.n*b.n,a.d*b.d);
  const bitlen = n => n.toString(2).length;
  function decode(w) {
    const e=Number((w>>52n)&2047n), f=w&FRAC;
    if(e===2047)throw Error("nonfinite public word");
    const m=e===0?f:f+(1n<<52n), power=e===0?-1074:e-1075;
    const n=(w&SIGN)?-m:m;
    return power>=0?rational(n<<BigInt(power)):rational(n,1n<<BigInt(-power));
  }
  function rn(a) {
    if(a.n===0n)return 0n;
    const sign=a.n<0n?SIGN:0n;
    let n=a.n<0n?-a.n:a.n,d=a.d;
    let exponent=bitlen(n)-bitlen(d);
    if(exponent>=0?(n<(d<<BigInt(exponent))):((n<<BigInt(-exponent))<d))exponent--;
    let step=Math.max(-1074,exponent-52);
    if(step>=0)d<<=BigInt(step);else n<<=BigInt(-step);
    let q=n/d,r=n%d;
    if(2n*r>d||(2n*r===d&&(q&1n)))q++;
    if(q===(1n<<53n)){q>>=1n;step++;}
    if(q<(1n<<52n)){
      if(step!==-1074)throw Error("subnormal step");
      return sign|q;
    }
    const biased=step+1075;
    if(biased<1||biased>2046)throw Error("oracle overflow");
    return sign|(BigInt(biased)<<52n)|(q-(1n<<52n));
  }
  const fromLE = text => {
    if(!/^[0-9a-f]{16}$/.test(text))throw Error("exact LE word");
    return BigInt("0x"+text.match(/../g).reverse().join(""));
  };
  const toLE = w => w.toString(16).padStart(16,"0").match(/../g).reverse().join("");
  const reference=new Map();
  for(const line of referenceText.trimEnd().split("\n")){
    const fields=line.split(" ");
    if(fields.length!==3)throw Error("frozen exp reference");
    const key=fromLE(fields[0]).toString();
    if(reference.has(key))throw Error("duplicate reference");
    reference.set(key,fromLE(fields[1]));
  }
  if(reference.size!==3843)throw Error("complete prior public reference");
  const one=rational(1n),two=rational(2n),bound=rn(rational(700n));
  const rawWords=[
    SIGN|0x7fefffffffffffffn,rn(rational(-701n)),rn(rational(-700n)),
    rn(rational(-1n)),SIGN|1n,SIGN,0n,1n,rn(one),rn(rational(700n)),
    rn(rational(701n)),0x7fefffffffffffffn,rn(rational(1n,1n<<24n))
  ];
  const output=[];
  let rounds=0;
  for(let i=0;i<rawWords.length;i++){
    const raw=rawWords[i],clip=(raw&MASK)>bound?(raw&SIGN)|bound:raw,negative=clip^SIGN;
    const exponential=reference.get(negative.toString());
    if(exponential===undefined)throw Error("predeclared exp reference point missing");
    const round=a=>{rounds++;return rn(a);};
    const denominator=round(add(one,decode(exponential)));
    const d=decode(denominator);
    const belief=round(rational(d.d,d.n));
    const callProduct=round(mul(two,decode(belief)));
    const call=round(sub(one,decode(callProduct)));
    const putProduct=round(mul(two,decode(belief)));
    const put=round(sub(decode(putProduct),one));
    const raw4=[rn(rational(BigInt(i+1))),rn(rational(-BigInt(i+1),2n)),i%2?SIGN:0n,raw];
    const words=[...raw4,clip,negative,exponential,denominator,belief,callProduct,call,putProduct,put,
      0n,raw4[0],raw4[1],raw4[2],call,put];
    if(words.length!==19)throw Error("complete public stages");
    output.push([...raw4,...words].map(toLE).join(" "));
  }
  return {text:output.join("\n")+"\n",rows:rawWords.length,downstream_RN_operations:rounds,
    reused_public_exp_reference_lookups:13,new_exp_evaluations:0,NumPy_calls:0,model_calls:0};
}
