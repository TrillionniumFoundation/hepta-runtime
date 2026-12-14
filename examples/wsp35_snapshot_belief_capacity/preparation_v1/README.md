# Preserved unexecuted WSP35 preparation v1

This complete source/protocol/qualification revision was never run on the actual WSP30 H or mother B. Its 15 tiny checks passed. Independent static review then found that exceptions after GO could leave the outer failure receipt with a zero LP-call upper bound even though its supervisor had recorded an upper bound of one. Popen attempts also needed separation from confirmed starts.

The issue was corrected before any scientific execution in the main v2 files. The original source, qualification receipt and protocol are preserved byte-for-byte here. The mathematical certificate core and loader/worker were unchanged. No actual model, snapshot analysis or solver was run under v1. Use the root-authorized final protocol for any later scientific attempt.
