# Require image proofs before local evaluation and adoption

This second experiment selects the same [candidate](candidate.json) as
[the registration and Service observation](README.md). Use the clean
checkout, Python environment and GNU binutils described there. It runs
locally on Linux x86-64 without a Rust binary or network connection.

From the Runtime root, run

```sh
python -I -B experiments/hia_pair_observation/worker_scene.py --hepta-root "${HEPTA_ROOT:?}"
```

After the read-only source and profile checks, each of the
[52 recorded tool calls](worker_observed.json) starts a fresh Python Worker.
All share one temporary state directory. The client checks the request and
response schemas, report digests and installation identity. The experiment
exercises all 12 HIA tools. It does not start an MCP endpoint, change the
default pair or target a deployed slot.

## What was checked

The client supplies two HIA assembly v2 programs for unsigned byte addition.
The baseline computes 6 + 1 and includes eight redundant additions of zero.
That smaller baseline keeps both programs inside the independent checker's
64-operation limit. The candidate adds 7 directly. Its Core and final ELF
digests match the candidate in the original 42-call scene.

Both images were independently checked before evaluation. The client reads
back the ELF bytes and the proof for each build using the pinned Hepta
[measurement helper](https://github.com/TrillionniumFoundation/Hepta/blob/780d89b6dd175fb9fbec183119b9fe23742c4c0b/experiments/hia_agent_plan_comparison/compare.py).
Each proof returned one satisfiable caller contract and four unsatisfiable
counterexample queries under the recorded model. This applies only to the
checked programs and assumptions.

The frozen objective requires Core admission, equivalence, encoding and
lowering refinement. Withholding the candidate's native refinement receipt
produced `E_HIA_CLAIM_REQUIRED` on both evaluation and adoption. The refused
adoption left no slot. With complete receipts, all 256 native results in
each image matched `(x + 7) mod 256`. Slot readbacks confirmed adoption
at generation 1, epoch 1, then restoration at generation 0, epoch 2.

The code section shrank from 519 to 197 bytes. Both shared files were
13,720 bytes. The file-size objective explicitly permits a tie so the
experiment can test the slot lifecycle. It establishes neither a speedup
nor net savings after search costs.
