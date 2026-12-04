# Installed native_jobs configuration graph

The installed public graph must change these four HIA members as a single unit:

| Member | Responsibility |
| --- | --- |
| `json` | Parse all five administrator-pinned roles without changing existing field indices. |
| `identity` | Include a present bundle in the installed identity; preserve omitted/null equivalence. |
| `validation` | Validate the five roles and retain the live HIA worker catalog check. |
| `rea_profiles_value` | Read the extended immutable arena without changing REA profile JSON or profile digests. |

The old REA value owner deliberately rejects the extended arena. Replacing only the first three members admits valid configuration at startup but makes the public REA profile request terminate the session. The original installed owner and REA gateway need no changes; their private snapshot edge carries the complete arena. This recipe does not add a public snapshot query or expose configured role paths or hashes.

## Reproduce against the pinned public graph

1. Run `python3 -I -S -B authoring/installed_native_jobs/author.py --current-native CURRENT/native --native-jobs REVIEWED/native --hepta HEPTA --output SOURCES`. Use the current-catalog source inputs on Runtime `e2cdc82b7ad4ff1874ebfaf56b4ab49511ae28f1` and the reviewed native job inputs on Runtime `5b7c5a88b44abee85101bebc7b8c2f3aeb4354cc`. The author refuses different input bytes. It reproduces the old REA source, derives the new one with the same renderer, and proves whole-source inverses to both validation inputs.
2. Compile the four files listed in `SOURCES/members.json` using the admitted `6056b159a3a9201017976f9f2d6b37910c72ac51` compiler with the `history.v1` profile, as embedded components, not standalone executables.
3. Run `python3 -I -S -B authoring/installed_native_jobs/stage.py --baseline BASELINE --packer-manifest PACKER --json JSON --identity IDENTITY --validation VALIDATION --rea-profiles-value REA --output OUTPUT`. `BASELINE` is the pinned public build directory; the other inputs are the original packer manifest and the four compiler manifests. The original HIA packer produces the ELF. The independent layout check verifies all 157 members, the original prefix and patch targets, and byte-for-byte recovery of the original frame.

The output is an opt-in candidate, not an installation, final compiler distribution, or source registry update. It does not activate generic job routing or any provider. When moving to a different base, re-derive the four members and qualify the public config startup, REA profile responses, tool catalog and actual configured application routes on that exact graph; do not transplant hashes or change historical validators.
