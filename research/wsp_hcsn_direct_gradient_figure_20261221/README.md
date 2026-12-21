# HCSN direct construction and gradient comparison

Exact aggregate counts from the fixed 14-arm experiment: 1,495 DEV and 3,498 exposed TEST rows. No new inference, fitting or scoring. OLS and feature-MSE GD share a target; label CE has a different objective. Full teacher training remains part of its provenance.

Rebuild with python render_from_report.py PATH_TO_PINNED_R12_REPORT in a fresh directory without rendered/. The source report SHA is enforced. The public renderer changes only the input path to a command-line argument; numerical data and layout match the original source. RENDER_RECEIPT records the original render, not a new execution. PNG, PDF and the complete original source archive are saved in the user Library.
