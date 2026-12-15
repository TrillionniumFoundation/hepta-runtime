// Pure exact metadata link; no filesystem, data generation or top-level execution.

const abs=x=>x<0n?-x:x;
function gcd(a,b){a=abs(a);b=abs(b);while(b){const t=a%b;a=b;b=t;}return a;}
function norm(n,d){if(d===0n)throw Error("zero denominator");if(d<0n){n=-n;d=-d;}const g=gcd(n,d);return [n/g,d/g];}
function frac(s){if(typeof s!=="string"||!/^[-]?\d+(\/\d+)?$/.test(s))throw Error("fraction");const a=s.split("/");return norm(BigInt(a[0]),a[1]?BigInt(a[1]):1n);}
function add(a,b){return norm(a[0]*b[1]+b[0]*a[1],a[1]*b[1]);}
function sub(a,b){return norm(a[0]*b[1]-b[0]*a[1],a[1]*b[1]);}
function divn(a,n){return norm(a[0],a[1]*BigInt(n));}
function cmp(a,b){const d=a[0]*b[1]-b[0]*a[1];return d<0n?-1:d>0n?1:0;}
function fs(a){return a[1]===1n?a[0].toString():a[0]+"/"+a[1];}
function dec(a,k=18){const neg=a[0]<0n,z=abs(a[0]),p=10n**BigInt(k),q=z*p/a[1];const t=q.toString().padStart(k+1,"0");return (neg?"-":"")+t.slice(0,-k)+"."+t.slice(-k);}

export function linkExistingBounds(headfree, axis) {
  // Caller must first authenticate exact original RESULTS bytes and source/owner scope.
  const c = axis.candidate_evaluations["1"];
  if (axis.accepted_reference_proposal_index !== 1) throw Error("original fixed AXIS1 authority");
  const keys = headfree.result.roots.map(x => x.world + "/" + x.law);
  if (keys.length !== 64 || new Set(keys).size !== 64 ||
      keys.some(k => !(k in axis.baseline_roots_exact))) throw Error("original64 root set");
  for (const x of headfree.result.roots) {
    if (cmp(frac(x.A_root_exact), frac(axis.baseline_roots_exact[x.world + "/" + x.law])) !== 0)
      throw Error("old A root mismatch");
  }
  let j = [0n, 1n];
  for (const k of keys) j = add(j, frac(c.root_values_exact[k]));
  j = divn(j, 64);
  const A = frac(headfree.result.equal64_root_average.A_root_exact);
  const U = frac(headfree.result.equal64_root_average.head_free_oracle_upper_root_exact);
  if (cmp(sub(j, A), frac(c.delta_J_exact)) !== 0) throw Error("reported delta");
  const fields = [c.group_primary_delta_exact, c.group_legacy_CVaR_delta_exact,
                  c.group_legacy_shortfall_delta_exact];
  if (!fields.every(o => Object.keys(o).length === 4)) throw Error("four groups each");
  const gateSigns = {
    primary: Object.values(fields[0]).every(s => cmp(frac(s), [0n, 1n]) >= 0),
    CVaR: Object.values(fields[1]).every(s => cmp(frac(s), [0n, 1n]) >= 0),
    ES0: Object.values(fields[2]).every(s => cmp(frac(s), [0n, 1n]) <= 0),
    strict_gain: cmp(j, A) > 0
  };
  if (!Object.values(gateSigns).every(Boolean) || cmp(U, j) < 0) throw Error("initial interval");
  const d = frac(axis.checkpoint_identities["1"].actual_delta_exact);
  if (cmp([abs(d[0]), d[1]], [1n, 16n]) > 0) throw Error("actual word radius");
  return {A_exact: fs(A), axis1_J_exact: fs(j), headfree_U_exact: fs(U),
          gap_exact: fs(sub(U, j)), reported_group_delta_signs: gateSigns,
          A_root_equality_checks: 64, AXIS1_root_sum: 64,
          original_graph_or_risk_reexecution: 0,
          inherited_authority: "full checkpoint, original graph and risk-distribution root audits"};
}
