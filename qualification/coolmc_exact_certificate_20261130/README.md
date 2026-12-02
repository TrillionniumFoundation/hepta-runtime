# Exact check of one published COOL-MC FrozenLake policy

The original rational PRISM model with control 33/100 has optimal reachability probability **68523329 / 83337029 = 0.82224348314600944077...**. The policy exported by the already completed original-author replay attains that value. The stored certificate covers all 17 states, all 68 enabled original choices, and all 64 non-goal Bellman inequalities.

This checks the author artifact from LAVA-LAB/COOL-MC at commit 4788369830edb55a2bed65ca9126dab53d3b4139, selected run rq1_frozen_lake_deepseek-v4-pro_s1. It does not generate a new policy, edit weights, train, or call an LLM.

## Original numerical result is preserved

| Evaluation | Initial reachability |
| --- | --- |
| Original author-code Double policy query | 0.8222313071917768 |
| Original author-code Double optimum query | 0.8222309208337081 |
| This rational-source certificate | 68523329 / 83337029 |

The original policy-minus-optimum discrepancy remains +3.8635806876e-7. The two Double values are below the rational result by about 1.2175954e-5 and 1.2562312e-5. We have not identified every internal floating-point coefficient or solver operation, so these are measured differences from the exact rational source semantics, not a recovered proof about Storm's internal arithmetic.

## Verify without Torch, Storm or a new linear solve

Obtain the original PRISM file from AUTHOR_SOURCE_REFERENCE.json at the exact author commit. Do not change its bytes. With Python's standard library, run:

```sh
python -I -B verify_certificate.py /absolute/path/to/frozen_lake.prism
```

The checker pins the retained source, actual exported DRN, original author result, all 100 before/after F32 words, certificate and exact result. It reparses all original guarded commands and independently checks the stored value and positive properness witnesses, then every Bellman inequality. It does not solve the linear system or execute a neural network.

The original generation script exact_certificate.py is retained byte for byte with its actual execution result. To reproduce that generation, use the original author-replay archive (439909 bytes, SHA256 bff05e0b796312f1ab38c007469b12aaa769b8253067d184097d80dbf651295a) from GitHub Actions run 46420149186, artifact 15378950752, the same original PRISM, and a new empty output path:

```sh
python -I -B exact_certificate.py /absolute/path/to/AUTHOR_REPLAY_PASS.zip /absolute/path/to/frozen_lake.prism /absolute/path/to/new-output
```

All complete original archives and source were separately retained as execution evidence. The source reference points to the author's own copy instead of assigning the author source our license.

## Cost and scope

The exact certificate generation used 0.116272 child CPU seconds and 0.166487 child wall seconds; its internal timed mathematical section used 0.022294 CPU seconds. Its predeclared limits were 20 CPU seconds (hard limit 21), an internal 25-second deadline, and an external 30-second child timeout.

COST_LEDGER.json preserves the prior failed dependency preparation, successful original-author replay, dependency costs and network-byte uncertainty. The original network constructor allocated random parameters and Adam before loading the fixed artifact, but no gradient update occurred. This exact check adds zero neural forwards, zero LLM calls, zero edits and zero worlds.

This is a finite-state property of the stated rational PRISM source and observed actions. It does not establish Hepta-model generalization, real-market safety, or transaction durability. The author already used ReLU hinge interpolation in the published network; that construction is not claimed as a new method here.
