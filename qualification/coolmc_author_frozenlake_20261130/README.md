# Frozen public COOL-MC author artifact replay

This isolated qualification recomputes one published policy from
[Weight-Space Programming of Policies and Their Verification via Model Checking](https://arxiv.org/html/2611.11604v1).
It does not query an LLM, run training, load private models, or change a deployed service.

The author repository is [LAVA-LAB/COOL-MC](https://github.com/LAVA-LAB/COOL-MC/tree/4788369830edb55a2bed65ca9126dab53d3b4139).
Its FrozenLake seed 1 policy has architecture 1 -> 16 ReLU -> 4, totaling 100 F32 parameters.
The original PRISM model has 17 states, with constants control=0.33 and start_position=0.
The selected PCTL query is Pmax=? [ F pos=15 ].

The workflow checks out the exact public author commit, verifies all source and input hashes,
and invokes the unchanged author get_env, make_agent, load_layers, set_weights, query,
and mdp_optimum functions. It performs one policy query and one optimal-MDP query.
The constructor initializes Linear weights and allocates Adam; all 100 weights are then
overwritten by the published artifact. This initialization is recorded separately from
training. No optimizer step, backward call, dataset repair, or LLM repair is allowed.

## Frozen acceptance and retained evidence

PROTOCOL.json fixes the selected artifact before execution, package versions, expected
numeric results and the author's tolerances. The policy query must agree with the published
0.8222313071917768 within 1e-6 and meet the author's threshold 0.8221309208337081.
The recomputed MDP optimum must agree with the published 0.8222309208337081 within 1e-6;
the policy must remain within the paper's 1e-4 optimality tolerance.

Every parameter word must match the published F32 artifact before and after checking.
The original exported test.drn, raw results, per-phase logs, complete input hashes,
installed dependency freeze, resolved wheel hashes, execution journal and costs are retained,
including failures. No quality-based rerun or seed selection is performed.

This is a fresh explicit dependency profile. The author repository pins Stormpy 1.12.0
through its documented environment, but only lower bounds for many other dependencies.
This qualification does not claim a byte-identical recreation of the original author's
unpublished Torch/NumPy environment.

## Budget and custody

The GitHub-hosted CPU job has a 15-minute limit and one CPU affinity slot.
The scientific child has 60/61-second soft/hard CPU limits and a 120-second parent timeout.
Dependency preparation is bounded to 650 seconds. After pip resolves the dependency plan,
all full wheel payloads are independently streamed, hashed, and constrained to 1 GiB total
and 512 MiB per wheel. Pip's preparatory metadata/resolution traffic is explicitly separate
and is not claimed to be exactly measured or zero. All installs are into a new disposable
virtual environment, use prebuilt wheels, and then proceed offline.

Only the public author source and published policy are checked out. The branch contains
new qualification code and public hashes; no private inputs or operator-host credentials
are used. This is a standalone research job, not a Runtime release or an MCP integration.

## Guarantee boundary

Storm computes a numerical property of a fixed policy within the supplied PRISM model.
The original implementation uses the Double model builder and its default numerical solver,
with published tolerances. It does not provide an exact-rational certificate here.
A verified returned policy need not satisfy the desired threshold if the repair round limit
was exhausted; this replay has explicit acceptance checks.

Agreement on this published policy does not demonstrate new LLM search ability, zero
development cost, private-model quality improvement, real-market safety, fresh-population
statistical validity, or crash-durable parameter transactions.

## Preserved dependency failure and explicit repair

The first run 46417386658 at cd10cf31c832ac6937deb013a64ad9ef61017c37 stopped
before the scientific child: pip selected Jinja2 3.1.6 from the PyTorch index with
an empty archive_info record. The required complete-wheel SHA check correctly refused it.
The failure used 17.8583 seconds wall and 5.0655 seconds child CPU; its complete artifact
is pinned in PROTOCOL.json. No author query or model forward was launched.

Revision 2 pins the same Jinja2 version to the official PyPI wheel URL and published
SHA-256. All author source, policy words, scientific budgets and acceptance thresholds
remain unchanged. The complete-wheel hash requirement remains mandatory. This is a new
source-qualified execution after a diagnosed preparation failure, not a quality rerun.
