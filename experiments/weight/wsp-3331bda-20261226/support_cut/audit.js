'use strict';
// Independent integer model of limb carry, scaling and quotient tests.
function cross(){
const Q=1n<<128n,D=1n<<90n,INT=(1n<<63n)-1n,
MASK=(1n<<24n)-1n, bits=(1n<<52n)-1n;
const l= (x)=>x&MASK;
let state=1611951n;
function rnd(){state=(state*6364136223846793005n+1442695040888963407n)&((1n<<64n)-1n);return state}
const split=(x,n=3)=>Array.from({length:n},(_,j)=>l(x>>BigInt(j*24)));
const join=(xs)=>[...xs].reverse().reduce((a,b)=>(a<<24n)+b,0n);
function mul(a,b,n,m){
 let A=split(a,n),B=split(b,m),out=[],carry=0n;
 for(let i=0;i<n+m;i++){
  for(let j=Math.max(0,i+1-m);j<Math.min(i+1,n);j++)carry+=A[j]*B[i-j];
  out.push(l(carry));carry>>=24n;
 }
 if(carry||join(out)!==a*b)throw Error("multiply");
 return join(out)
}
function accumulate(slot,mant,e,weight){
 let r=e<947?Math.min(53,947-e):0,scale=e>947?e-947:0;
 let mantQ=mant>>BigInt(r),off=Math.floor(scale/24),s=BigInt(scale-off*24);
 let err=((mantQ<<BigInt(r))===mant?0n:weight);
 let carry=0n,part=0n,init=join(slot),x=split(mantQ),y=split(weight);
 for(let k=0;k<6;k++){
  let p=carry;
  for(let j=0;j<3;j++)if(k-j>=0&&k-j<=2)p+=x[j]*y[k-j];
  let d=l(p);carry=p>>24n;
  let t=(d<<s)+part+slot[off+k];slot[off+k]=l(t);part=t>>24n;
 }
 for(let j=off+6;part&&j<9;j++){
    let t=slot[j]+part;slot[j]=l(t);part=t>>24n;
 }
 const exact=mant<<BigInt(e===0?1:e),den=1n<<947n;
 if(part||carry||join(slot)!==init+weight*(exact/den)||err!==(exact%den?weight:0n))throw Error("aggregate")
 return err;
}
let sticky=0,cases=0,groups=0;
for(let g=0;g<1024;g++){
 let M=0n,u=Array(9).fill(0n),v=Array(9).fill(0n),extra=0n;
 for(let j=0;j<64;j++){
    const w=(rnd()>>7n)||1n;
    const e=j<6?[0,1,946,947,1022,1023][j]:Number(rnd()%1024n);
    const mant=e===1023?1n<<52n:(rnd()&bits)+(e?1n<<52n:0n);
    let err=accumulate(rnd()&1n?u:v,mant,e,w);M+=w;extra+=err;
    if(err)sticky++;
    cases++;
 }
 const U=(join(u)>join(v)?join(u)-join(v):join(v)-join(u))+extra
 if(M>INT||U>Q*M)throw Error("range")
 const M2=mul(M,M,3,3),Dq=mul(M2,1n<<166n,6,7),U2=mul(U,U,9,9);
 const q=(U2+Dq-1n)/Dq,d1=mul(q,Dq,5,13)-U2;
 const H=Q/2n+rnd();
 const R=(M*Q)-rnd();
 const Dt=mul(M2,H<<38n,6,7),R2=mul(R,R,9,9),t=R2/Dt,d2=R2-mul(t,Dt,5,13)
 if(q!==(U2*D+M2*Q*Q-1n)/(M2*Q*Q)||d1<0n||d1>=Dq||t!==R2*D/(M2*Q*H)||d2<0n||d2>=Dt)throw Error('quotient');
 groups++;
}
return {groups,cases,sticky}
}
console.log(JSON.stringify(cross()));
