# Preservation of the native cohort qualification

The original v4 qualification evidence and the complete source contents used for its Rust build have been preserved without repeating the native experiment.

| Item | Verified contents |
|---|---:|
| Members of the original 302-member evidence archive | 301 |
| Source files in the original final build closure | 656 of 656 |
| Members of the new preservation ZIP | 963 |

The new preservation archive is 9,040,936 bytes, SHA-256 e6176b6f4878896da8cf4584b2df59f4b1fb2f1678b67944e64a81b1350f5972. It includes the 301 original members, all 656 reconstructed source file contents, and six indices or reconstruction records.

The remaining absent original member is runtime-cohort-final-source.tar.gz (2,634,188 bytes; SHA-256 ab4f06b92c436263b949e9e19a8e95b5e3674d75d63cab2ef766df5abaf81932). Its 656 individual file contents are all recovered and match the pre-existing build closure. The compressed archive bytes and source metadata have not been recovered. The new ZIP is not described as byte-identical to the original full archive.

reconstruct_evidence.py binds the saved subset, original inputs, source proposal, and three fixed Git base fixtures by exact byte count and digest. It does not execute a binary or alter a service, model, source checkout, or ledger. FINAL_SOURCE_CLOSURE.json is the original closure, preserved byte-for-byte. RECOVERY_SUMMARY.json is the summary contained in the new archive; ARCHIVE_IDENTITY.json records the completed archive's identity.

These records strengthen preservation of the already reported research qualification. They do not constitute a new build, a new performance result, or completion of the repository's separate dev release gates.
