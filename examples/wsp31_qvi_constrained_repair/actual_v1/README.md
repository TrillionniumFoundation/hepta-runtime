# WSP31: collected QVI head-repair experiment

## Observed result

Both fixed parents returned **DOMAIN_UNREACHABLE_CERTIFIED**. No candidate checkpoint was accepted or generated. The exact rational LP upper bounds were approximately -0.8546720298683418 for trained_raw and -0.1032944022994836 for trained_anchored_folded, each strictly below the frozen target margin 2^-20.

This is a result about the frozen repair domain: the last 90 physical head words, an L-infinity update radius of 1, the original fixed error E (original training row ID 0 for each parent), and nondecreasing pairwise correct-class margins on every originally correct exposed fit/development row R. Pairwise margin nondecrease is a sufficient condition for mathematical cross-entropy nonincrease. It is not a necessary condition. These certificates do not rule out other 90-word repairs, weaker retention constraints, representation changes, or the global NDU objective.

## Actual work performed

| Quantity | Observed |
|---|---:|
| Fixed parents evaluated | 2 |
| Full original-oracle baseline batches | 236 |
| Examples evaluated | 14,988 |
| LP solver run calls | 2 |
| QP solver run calls | 0 |
| Candidate encoding / candidate forward | 0 / 0 |
| Backpropagation calls | 0 |
| Official-test examples / arrays deserialized | 0 / 0 |
| Accepted candidate cases | 0 |
| Scientific wall / CPU seconds | 213.452781069 / 212.516773714 |
| Transport setup seconds | 8.963140179 |
| Total payload wall seconds | 225.312777671 |

The conditional QP and serialized-candidate gates were not reached because both LP upper certificates established unreachability. Their previously qualified implementation is not being presented as actual QVI execution evidence. The original checkpoints remain unchanged; this is not a live rollback result.

| Parent | Fit correct / rows | Development correct / rows | Fit CE | Development CE |
|---|---:|---:|---:|---:|
| trained_raw | 4494 / 5999 | 1135 / 1495 | 0.8777728827952872 | 0.8831986418328498 |
| trained_anchored_folded | 5435 / 5999 | 1357 / 1495 | 0.2872611967093473 | 0.2814154164290691 |

These are new complete original-NumPy-oracle baselines on the frozen exposed splits. Old private caches were not scientific inputs. The development split was used for optimization/protection; neither independent generalization nor trading returns were measured. A separate post-execution historical comparison is not yet included in this first publication package.

## Identity and collection

Scientific source commit: 798e28c5a0717a40a89762629edbf7be85417296.
Scientific protocol SHA-256: f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57.
Transport payload SHA-256: a704ed1c324623295844c904d23ef30d858d43429bfed42d4e5cea39fc4d138b.
Transport publication commit: 771e8711afffb0ddbc80d322d73feb28af1eb30a.

The one executed request was wsp31-qvi-repair-kaggle-20261214-5177-v1, on the fixed qiqian Kaggle CPU route, kernel 152127163 version 1. The execution retained one CPU affinity and a 4 GiB address-space limit. This does not assert that the provider allocated exactly 4 GiB of physical RAM.

Two initial collection attempts failed at transport/download level. No scientific execution was repeated. Read-only recovery retained 36 verified files from its first pass and recovered the remaining 5,383,307-byte LP certificate on its second pass. The full original-version output set contains 37 payload files, 16,349,155 bytes; its 6,060-byte execution manifest has SHA-256 2ab10db5ac5cf6073af419adad6bd5f593292956aeb2826385fac284ce8547e0.

The installed official cache-import interface freshly reverified that original version and manifest, checked complete file coverage and every declared payload hash, and recorded policy fresh-manifest-and-recovered-cache-v1. The router reached COLLECTED at 2026-12-14 15:37:20 UTC with all 38 files, totaling 16,355,215 bytes. Provider display-name/size conflicts are preserved as warnings; verification used the original-version execution manifest and local hashes. Recovered cache bytes are not described as new HTTP downloads.

## Evidence boundaries

public_evidence contains the exact bytes from the cloud-generated public archive. PRIVATE_ARTIFACT_MANIFEST.json exposes only private member names, sizes and SHA-256 values. Raw parameter-related arrays, LP vectors, per-sample snapshots and private runtime details remain in the private archive on the authorized operator host.

COLLECTED_EVIDENCE_AUDIT.json records full-archive and member integrity, the 45 frozen source identities, 14 original public inputs, pinned Python/wheels/HiGHS ELF, and actual execution counters. No model or solver was run by that audit.

Independent review of the actual scientific evidence is pending at this package seal. The earlier source/transport reviews and qualifications remain distinct. Further label-retention analysis is a separate static proposal; this package authorizes no new LP, QP, forward pass, target reselection, or threshold change.
