# ADR 0015 — Source-backed evidence annotations and bounded profiles

- Status: accepted; implemented and published in 4.0.0 (9 October 2026)
- Date: 2026-10-07
- Decider: Lucas Henrique Grifoni
- Supersedes: ADR 0011 profile annotations; corrects ADR 0008 references
- Implements: ADR 0014 descriptions

## Decision

Use the published CISA 2026 list and G7 AI SBOM paper to report presence states,
not compliance. Keep unsupported format fields explicit: each element is
`present`, `declared_unknown` (an explicit NOASSERTION/NONE/UNKNOWN), `absent`,
`not_machine_checkable` or `unsupported_mapping`. Retain the legacy
2025 keys for compatibility. Add no evidence type or framework enum.

Use release-bound operator context for CRA clocks and SRP 1.4 completeness.
KEV and EPSS are intelligence inputs, not product-specific exploitation,
awareness or legal applicability. The profile does not submit a notification.
Context-derived deadlines participate in integrity checks.

Pin the FedRAMP CR26 rules and offer six supporting-evidence KSI controls as
ORG_INTERNAL project mappings. Keep the old catalog's identifiers available
as legacy internal checks. Remove the unsupported retention duration.

Replace invented AI task IDs with actual SP 800-218A references. Model-card
support uses PO.1.2 N1, which explicitly discusses model documentation.
Safety/bias and deployed-agent inventory remain project policy. Do not compose
an apparent official AI 600-1 crosswalk from different publications.

Include the preserved CSF 2.0 references in catalog descriptions now that the
CISA change already intentionally moves the default digest. Practice-level
references are unions over the tasks in the preserved SSDF 1.1 export.

## Scope and rejected alternatives

B1 automatic BOD/SSVC decisions are deferred: deployed exposure and decision
inputs do not come from a release artifact alone. A dedicated assertion reader
requires a separate input/schema review. E1 automatic GPAI conformance is
dropped from this release; manual review can use existing evidence without
treating it as complete legal documentation. D3 is limited to source corrections.

No regulator-native submission payload, regulatory certification, new scanner,
watch service, evidence predicate language or schema expansion is introduced.

## Verification and migration

Tests cover all 17 CISA and 50 G7 keys, paired hashes, root components, SPDX
limitations, source identifiers, CRA release binding, field stages, calendar
clocks and deadline tampering. The existing snapshot changes intentionally.
The typed bundle schema stays at 2.1.0; catalog and metadata hashes change.

[Migration and limitations](../evidence-profile-migration.md) records flags,
compatibility, clocks, manual review boundaries, concurrency recovery and sources.
[CR26 provenance](data/0015-fedramp-cr26-provenance.json) records the official
rules version, commit and selected KSI/SP 800-53 references.

Update 2026-10-16: re-pinned to CR26 2026.10.13.01 (commit `a89d7847`). That
revision changed only the SP 800-53 references and change history of the six
selected KSIs; their statements are unchanged, so the evidence mapping is too.
The provenance file now records the new revision. The SRP field stages above
were checked against ENISA glossary 1.5 (15 October 2026), which kept the 1.4
field ids and per-stage requirements.

Update 2026-11-25: re-pinned to CR26 2026.11.02.01 (commit `64fa7695`), which
rewords the KSI-SCR-MIT statement into the passive voice without changing what
it asks; the SP 800-53 references of the six KSIs are unchanged. The SRP table
follows ENISA glossary 1.6 (21 October 2026): optional field 7a is accepted,
i38 is no longer required at 72h and v26a is required at no stage.

Update 2026-12-03: the SRP table follows ENISA glossary 1.7 (27 November
2026), which keeps the 1.6 field ids and per-stage requirements.

Update 2026-12-08: re-pinned to CR26 version 33 (commit `43e916b3`). It adds
`varies_by_class` to the six selected KSIs, MAY for Class A and MUST for
Classes B, C and D, and drops the `FRC-CLA-MFR` rule the catalog cited for
Class A. Statements and SP 800-53 references are unchanged, so the evidence
mapping is too, and the catalog stays class-agnostic.

Update 2026-12-21: the SRP table follows ENISA glossary 1.8 (21 December
2026), which keeps the 1.7 field ids and per-stage requirements.
