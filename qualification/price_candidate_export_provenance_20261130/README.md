# Candidate export provenance correction

This directory fixes an unexecuted future consumer, separate from the HTTP diagnostics patch. The old exporter checked complete payload bytes and fixed scientific bindings, but unconditionally wrote `cloud_source_or_provider_attestation_checked_by_external_collector=true` without receiving or validating that external receipt. That claim was not justified by the exporter.

Version 2 changes only the schema/status/provenance labels. It records that this script has not checked external provider attestation and that an authenticated external source binding is required before claiming cloud provenance. All scientific payload, finite-word, candidate, fixed-arm and cost checks remain byte-identical after reversing the declared replacements. Both source versions remain available; neither has exported an actual result.

The source-only qualification parsed both versions and compiled v2 without executing either exporter. It used 0.003567401 CPU seconds and made zero artifact, model or provider calls. This is not an end-to-end exporter qualification.

The earlier cloud submission remains UNKNOWN, and the later permission-denied observation does not erase that uncertainty. This change neither observes that request again nor submits a replacement. No original numerical protocol, candidate, production source, cloud identity or permission is modified.
