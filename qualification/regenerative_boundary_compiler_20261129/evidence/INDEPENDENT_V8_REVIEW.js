// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
// Independent literal-formula V8 audit of the original three #6739 fixtures.
// Run with node, or paste into code mode; no model, filesystem, network, or package dependency.

function independentBoundaryReview(fixtures) {
  let residualCalls=0, sampledStates=0;
  const results=[];
  for(const fixture of fixtures){
    const [mu,sigma,rho,a,d,alpha,ell,K]=fixture.parameters;
    const k=(mu+Math.sqrt(mu*mu+2*rho*sigma*sigma))/(sigma*sigma);
    const slope=alpha/rho, eta=Math.exp(-rho*d);
    const P=y=>slope*y+alpha*mu/(rho*rho)-ell/rho;
    const Rgap=x=>{residualCalls++;return P(a-x)+slope/k+K-eta*(P(a)+(slope/k)*Math.exp(-k*x));};
    let lo=1e-4,hi=8;
    const endpointSigns=[Rgap(lo),Rgap(hi)];
    if(!(endpointSigns[0]>0&&endpointSigns[1]<0)) throw Error("bad literal-formula bracket");
    let iterations=0;
    for(let j=0;j<80;j++){
      const x=(lo+hi)/2;if(x===lo||x===hi)break;
      iterations++; const r=Rgap(x); if(r>0)lo=x; else hi=x;
    }
    const x=(lo+hi)/2,b=a-x;
    const residual=Rgap(x);
    const generalAmplitude=(eta*P(a)-K-P(b))/(1-eta*Math.exp(-k*x));
    const active=y=>P(y)+generalAmplitude*Math.exp(-k*(y-b));
    const stop=eta*active(a)-K;
    let maxActiveODE=0,minObstacle=0,maxStopResidual=-Infinity;
    const samples=[];
    for(const y of [b-1,b,b+x/2,a,a+1]){
      sampledStates++;
      const continuing=y>b, decay=Math.exp(-k*(y-b));
      const v=continuing?active(y):stop;
      const v1=continuing?slope-k*generalAmplitude*decay:0;
      const v2=continuing?k*k*generalAmplitude*decay:0;
      const ode=mu*v1+0.5*sigma*sigma*v2-rho*v+alpha*y-ell;
      if(continuing)maxActiveODE=Math.max(maxActiveODE,Math.abs(ode));else maxStopResidual=Math.max(maxStopResidual,ode);
      minObstacle=Math.min(minObstacle,v-stop);
      samples.push({state:y,continuing,ode,obstacle:v-stop});
    }
    const row={name:fixture.name,boundary:b,boundary_difference:Math.abs(b-fixture.expected_boundary),reset_value:active(a),reset_difference:Math.abs(active(a)-fixture.expected_reset_value),literal_residual:residual,iterations,endpointSigns,amplitude_smooth_pasting_difference:Math.abs(generalAmplitude-slope/k),value_matching_difference:Math.abs(active(b)-stop),maxActiveODE,minObstacle,maxStopResidual,samples};
    if(row.boundary_difference>2e-12||row.reset_difference>2e-12||maxActiveODE>1e-11||minObstacle< -1e-11||maxStopResidual>1e-11)throw Error("independent review failed "+fixture.name);
    results.push(row);
  }
  return{schema:"hepta.affine-boundary.independent-v8-review.v1",arithmetic:"JavaScript V8 F64; not Rust execution and not interval arithmetic",method:"Original unconditioned residual in gap coordinate; general fixed-policy amplitude from renewal matching, independent of native stable residual rewrite and smooth-pasting amplitude substitution.",results,residual_evaluations:residualCalls,sampled_states:sampledStates,model_forwards:0,gradient_steps:0,parameter_edits:0,native_compilation_or_execution_performed:false};
}

const FIXTURES = [
  {
    "name": "task_0",
    "parameters": [
      -0.15,
      0.35,
      0.2,
      1,
      0.25,
      1,
      0.4,
      0.3
    ],
    "expected_boundary": 0.546649206678534,
    "expected_reset_value": 2.6288942060276095
  },
  {
    "name": "task_1",
    "parameters": [
      -0.4,
      0.6,
      0.35,
      1.2,
      0.4,
      0.7,
      0.3,
      0.5
    ],
    "expected_boundary": 0.14857937414030664,
    "expected_reset_value": 0.725914208368853
  },
  {
    "name": "task_2",
    "parameters": [
      0.1,
      0.25,
      0.15,
      0.8,
      0.1,
      1.3,
      0.2,
      0.15
    ],
    "expected_boundary": 0.651849185314199,
    "expected_reset_value": 12.438448973429733
  }
];
const RESULT = independentBoundaryReview(FIXTURES);
if (typeof text === "function") text(RESULT);
else console.log(JSON.stringify(RESULT, null, 2));
