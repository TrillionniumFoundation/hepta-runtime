# Frozen public WSP record audit

Read REPORT.zh-CN.md for the findings and mathematical transfer to Hepta. ACTUAL_RESULT.json comes from one bounded code-mode execution of audit.js with the exact inputs in INPUT_MANIFEST.json. It recounts published outcomes and does not rerun the authors' models or simulators or independently rejudge text answers.

To reproduce the arithmetic with Node.js, run `node run_audit.mjs` from this directory. The CLI adapter reads only these local files and emits a fresh result on stdout; elapsed_wall_ms will differ. No network, packages, GPUs, author code execution or credentials are required. The adapter itself was added after the one recorded function execution and was not separately rerun.

Eight paired files share some seed ranges; the 11 control comparisons reuse outcomes. Do not pool them as independent episodes. Text benchmark correctness values are author labels; raw generation hashes are syntax checked only.

Original outcome records remain under their upstream MIT notices (LICENSE.weightsmith and LICENSE.openwsp). The author method is included for inspection, not invoked by the audit.
