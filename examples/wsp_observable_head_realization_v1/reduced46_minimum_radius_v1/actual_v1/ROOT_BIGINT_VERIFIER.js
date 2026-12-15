function verifyReduced46(audit, cert, solver) {
  const need=(v,s)=>{if(!v)throw Error(s);};
  const abs=n=>n<0n?-n:n;
  const gcd=(a,b)=>{a=abs(a);b=abs(b);while(b){const t=a%b;a=b;b=t;}return a;};
  const Q=(n,d=1n)=>{need(d!==0n,"zero denominator");if(d<0n){n=-n;d=-d;}const g=gcd(n,d);return [n/g,d/g];};
  const parse=s=>{need(typeof s==="string","fraction string");const a=s.split("/");need(a.length<=2,"fraction syntax");return Q(BigInt(a[0]),a.length===2?BigInt(a[1]):1n);};
  const add=(a,b)=>Q(a[0]*b[1]+b[0]*a[1],a[1]*b[1]);
  const mul=(a,b)=>Q(a[0]*b[0],a[1]*b[1]);
  const div=(a,b)=>Q(a[0]*b[1],a[1]*b[0]);
  const eq=(a,b)=>a[0]*b[1]===b[0]*a[1];
  const out=a=>a[1]===1n?String(a[0]):String(a[0])+"/"+String(a[1]);
  const neg=a=>[-a[0],a[1]];
  const approx=a=>Number(a[0])/Number(a[1]);
  const word=u=>{
    const sign=u>>63n?-1n:1n, e=Number((u>>52n)&2047n),f=u&((1n<<52n)-1n);
    need(e!==2047,"finite F64");
    let n=e?((1n<<52n)+f):f,p=(e?e-1023:-1022)-52;
    return p>=0?Q(sign*(n<<BigInt(p))):Q(sign*n,1n<<BigInt(-p));
  };
  const fromNumber=v=>{
    need(typeof v==="number"&&Number.isFinite(v),"finite solver number");
    const dv=new DataView(new ArrayBuffer(8));dv.setFloat64(0,v,false);
    return word((BigInt(dv.getUint32(0,false))<<32n)|BigInt(dv.getUint32(4,false)));
  };
  const fromHex=s=>{
    const m=/^(-?)0x([0-9a-f]+)\.([0-9a-f]+)p([+-]?\d+)$/.exec(s);
    need(!!m,"Python hex word");let n=BigInt("0x"+m[2]+m[3]);if(m[1])n=-n;
    const p=Number(m[4])-4*m[3].length;
    return p>=0?Q(n<<BigInt(p)):Q(n,1n<<BigInt(-p));
  };
  const hword=(s,k)=>{
    const part=s.slice(16*k,16*k+16);need(part.length===16,"H word length");
    return word(BigInt("0x"+part.match(/../g).reverse().join("")));
  };
  need(audit.support.length===46&&cert.support.length===39&&solver.row_dual.length===340,"frozen dimensions");
  const positive=solver.row_dual.slice(0,46).map((x,i)=>[x,i]).filter(([x])=>x>0);
  need(positive.length===39,"all 39 positive retained multipliers");
  let total=Q(0n);for(const [v] of positive)total=add(total,fromNumber(v));
  need(eq(total,parse(cert.normalization_raw_sum_exact)),"normalization sum");
  let beta=Q(0n),strict=Q(0n),mass=Q(0n),products=0;const q=Array.from({length:147},()=>Q(0n)),seen=new Set(),states=new Set();
  for(const row of cert.support){
    const i=row.reduced_row;need(Number.isInteger(i)&&i>=0&&i<46&&!seen.has(i),"support index");seen.add(i);
    const original=audit.support[i], s=original.original_support;
    need(row.row===i&&row.original_row===s.row&&row.flat===s.flat&&row.target===s.target&&row.competitor===s.competitor&&row.strict===s.strict,"original row membership");
    need(s.strict===(s.competitor<s.target),"first index");
    const raw=fromNumber(solver.row_dual[i]);need(raw[0]>0n&&eq(raw,fromHex(row.raw_dual_word)),"same positive binary64 dual");
    const mu=div(raw,total);need(eq(mu,parse(row.mu_exact)),"normalized multiplier");
    need(eq(parse(s.original_m_exact),parse(row.original_m_exact))&&eq(parse(s.original_m_exact),parse(original.independent_margin_exact)),"same audited margin");
    need(eq(add(Q(1n,65536n),neg(parse(s.original_m_exact))),parse(row.original_rhs_exact)),"exact unrounded RHS");
    beta=add(beta,mul(mu,parse(s.original_m_exact)));mass=add(mass,mu);if(s.strict)strict=add(strict,mu);states.add(s.flat);
    for(const [a,sign] of [[s.target,1],[s.competitor,-1]]){
      if(![1,2,3].includes(a))continue;
      for(let k=0;k<49;k++){q[(a-1)*49+k]=add(q[(a-1)*49+k],mul(mu,mul(Q(BigInt(sign)),hword(original.H49_words_hex,k))));products++;}
    }
  }
  need(eq(mass,Q(1n))&&eq(beta,parse(cert.beta_exact))&&eq(strict,parse(cert.strict_support_mass_exact)),"exact aggregates");
  need(q.length===cert.q.length,"q length");for(let k=0;k<147;k++)need(eq(q[k],parse(cert.q[k])),"q coordinate "+k);
  let n1=Q(0n),n2=Q(0n);for(const z of q){n1=add(n1,Q(abs(z[0]),z[1]));n2=add(n2,mul(z,z));}
  need(eq(n1,parse(cert.q_L1_exact))&&eq(n2,parse(cert.q_L2_squared_exact)),"exact norms");
  need(beta[0]<0n&&n1[0]>0n&&strict[0]>0n,"nontrivial open-boundary case");
  const closed=div(neg(beta),n1),uniform=div(add(Q(1n,65536n),neg(beta)),n1);
  need(eq(closed,parse(cert.closed_label_radius_lower_exact))&&eq(closed,parse(cert.strict_first_index_open_radius_boundary_exact)),"closed and strict radius");
  need(eq(uniform,parse(cert.lower_radius_exact)),"uniform radius");
  const l2closed2=div(mul(beta,beta),n2),num=add(Q(1n,65536n),neg(beta)),l2uniform2=div(mul(num,num),n2);
  need(eq(l2uniform2,parse(cert.reference_norm2_lower_bound_exact)),"uniform L2 squared");
  need(!cert.global_first_index_reference_excluded&&!cert.global_closed_label_reference_excluded&&!cert.global_uniform_reference_excluded,"no global exclusion");
  return {schema:"root-independent-bigint-reduced46-certificate-v1",status:"PASS_ORIGINAL_39_ROW_RATIONAL_RECONSTRUCTION",arithmetic:"Independent JavaScript BigInt integer ratios; no Python Fraction or solver imports",positive_rows:39,unique_supported_states:states.size,exact_coefficient_products:products,q_coordinates:147,normalized_mass_exact:out(mass),beta_exact:out(beta),strict_mass_exact:out(strict),q_L1_exact:out(n1),q_L2_squared_exact:out(n2),first_index_necessary_radius_relation:">",closed_radius_lower_exact:out(closed),closed_radius_lower_approx:approx(closed),uniform_tau_radius_lower_exact:out(uniform),uniform_tau_radius_lower_approx:approx(uniform),first_index_L2_lower_squared_exact:out(l2closed2),first_index_L2_lower_approx:Math.sqrt(approx(l2closed2)),uniform_L2_lower_squared_exact:out(l2uniform2),uniform_L2_lower_approx:Math.sqrt(approx(l2uniform2)),first_index_inherited_original_rows:18655,all_original_rows_reread:false,reduced_primal_accepted:false,whole_F64_infeasibility_proven:false,new_LP_model_DP_HIA_calls:0,scope:"The same fixed target and inherited audited frozen-H/terminal reference only; no all-target/global-NDU claim."};
}
