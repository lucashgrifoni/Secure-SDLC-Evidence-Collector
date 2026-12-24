# ADR 0007 — in-toto Statement predicate type variants

- Status: accepted; `witness` and `slsa-provenance` deprecated, see the amendment about them
- Date: 2026-05-19
- Deciders: Lucas Henrique Grifoni
- Supersedes: none
- Superseded by: none

## Context

Tier 5.5 added the `sdlc-evidence statement` command, which wraps an
`EvidenceBundle` as an in-toto Statement v1 with a single
predicateType:

```
https://github.com/lucashgrifoni/secure-sdlc-evidence-collector/predicate/sdlc-evidence/v1
```

That URI is project-native and unique, which is correct for declaring
"this attestation carries Secure SDLC evidence." It is also the wrong
URI to advertise when the downstream verifier gates on a specific
predicateType from the Witness or SLSA ecosystems. Two concrete cases
surfaced during Tier 6 / v2.0 planning:

1. **Witness-based verification.** Witness
   (https://witness.dev) emits and consumes in-toto Statement v1
   envelopes with predicate types under the `witness.dev` namespace
   (`https://witness.dev/attestations/<attestor>/v0.1`). A Witness
   verifier configured to gate on Witness predicates ignores our
   project-native URI by design.
2. **SLSA provenance interop.** Tooling such as `slsa-verifier`,
   Kyverno verifyImages, and Sigstore policy-controller often gate on
   `predicateType == "https://slsa.dev/provenance/v1"`. Without that
   exact URI on the wire, the bundle cannot stand in for a SLSA
   provenance attestation even if the bundle carries equivalent build
   metadata.

## Decision

Add a `--predicate-type` CLI flag on `sdlc-evidence statement` with
three accepted values:

| Name | predicateType URI | Use case |
|---|---|---|
| `evidence-bundle` (default) | `https://github.com/lucashgrifoni/secure-sdlc-evidence-collector/predicate/sdlc-evidence/v1` | Project-native; current behaviour preserved as the default. |
| `witness` | `https://witness.dev/attestations/custom/sdlc-evidence/v0.1` | Witness-compatible custom attestation. Verifiers gating on `witness.dev/*` accept it without bespoke parsers. |
| `slsa-provenance` | `https://slsa.dev/provenance/v1` | SLSA Provenance v1 URI. Use when the bundle should travel where a SLSA predicate is expected. |
| `svr` (added 2026-08-07) | `https://in-toto.io/attestation/svr/v0.2` | in-toto Simple Verification Result. Use where a policy engine gates on *verified properties* rather than on raw evidence. |

For the first three variants the wire format of the in-toto Statement
and the predicate payload do **not** change: the bundle is still
embedded as `predicate` in full, the `subject` still carries the
structural SHA-256 of the bundle, and the Statement type is still
`https://in-toto.io/Statement/v1`. Only the advertised `predicateType`
differs.

### Amendment 2026-08-07 — `svr` breaks that invariant, deliberately

The `svr` variant is the first whose **predicate is not the bundle**.

in-toto vetted the SVR predicate for precisely what this project
produces: "evidence that an artifact has been evaluated against one or
more policies". Unlike `witness` and `slsa-provenance`, SVR has a
mandatory shape of its own — `verifier` (with `id` and `policies`),
`timeCreated`, and `properties` — and it is small enough that a
consumer really will validate it. Embedding a bundle there, as the
other variants do, would advertise `svr/v0.2` while shipping a body
that fails the SVR schema. Handing a verifier a predicate that lies
about its own type is the exact failure this project exists to expose,
so the variant emits a real SVR predicate instead.

Three decisions inside that predicate are worth recording:

- **`properties` lists only what passed.** One entry per control
  evaluated as MET, plus `SDLC_EVIDENCE_RELEASE_READY` when the
  bundle's own verdict is `ready`. Partial, missing, waived and
  not-applicable controls are absent. SVR states *verified* properties,
  so "not listed" must read as "not asserted", never as "asserted to be
  failing".
- **`timeCreated` reuses the bundle's `generated_at`**, not the wall
  clock, so the export stays a pure function of its input and re-running
  it on the same bundle is byte-identical. Reading the clock here would
  have made the one determinism guarantee the project sells untrue for
  this output.
- **`policies` is an empty array.** The spec permits it, and a
  ResourceDescriptor requires at least one of `uri`, `digest` or
  `content`. The bundle records no resolvable identifier for the control
  catalogue it was evaluated against, so anything non-empty here would
  be invented provenance. **Follow-up:** recording the catalogue
  identity in the bundle would let this be populated honestly, and is
  worth a future change.

Because the bundle is not carried, a consumer who needs the underlying
evidence should take one of the other three variants (or the bundle
itself) alongside the SVR.

## Consequences

- Backward-compatible: default behaviour is unchanged. Pipelines that
  do not pass `--predicate-type` keep emitting the project-native URI.
- Extensible: future verifiers that need a different URI can be added
  to the literal type and the dispatch table in
  `evidence_collector.exporters.intoto` without changing call sites.
- Honest about semantics: the `slsa-provenance` variant **does not**
  rewrite the bundle into the canonical SLSA provenance shape. It only
  changes the advertised URI so the bundle can sit where a SLSA
  predicate is expected. Consumers that need the strict SLSA build
  definition / run details fields should treat the bundle as a richer
  envelope around what would otherwise be SLSA-shaped metadata.
- DSSE envelope round-trip preserves the chosen `predicateType` (test
  pinned in `tests/unit/test_intoto_export.py`).

## Alternatives considered

- **One predicate per attestor (Witness-style).** Witness models
  attestations per attestor (git, material, product, policy, …). We
  could emit several predicates per bundle. Rejected for v2.0: the
  bundle is the unit of evidence we ship, not a collection of
  per-attestor sub-attestations. The custom Witness predicateType
  carries the whole bundle and lets Witness verifiers gate on it.
- **Embed the SLSA build definition / run details in the predicate.**
  Tempting for the `slsa-provenance` mode, but the bundle already
  contains the source release context (`release_id`, `commit_sha`,
  `pipeline_run_id`, `build_id`, `tag`), so re-shaping would duplicate
  data and create a second source of truth. Deferred to a future ADR
  if downstream SLSA tooling proves too strict in practice.
- **Negotiate the predicateType via a config file.** Possible but
  premature: three options are enough today, and a CLI flag keeps the
  decision visible in pipeline definitions.

## Verification

Run `python -m pytest tests/unit/test_intoto_export.py -k predicate`
to exercise the variants. Each variant emits the advertised
predicateType, preserves the subject digest, and survives the DSSE
base64 round-trip.

## Amendment 2026-11-09 — what the `witness` and `slsa-provenance` URIs do not give you

The decision stands; two statements above are stronger than what was
checked, so they are qualified here instead of rewritten.

- **`witness` is a namespaced URI, not tested Witness compatibility.** The
  table and the alternatives section say Witness verifiers accept the
  variant without bespoke parsers. That was never run end to end.
  go-witness has no `custom` attestor (its `attestation/` directory lists
  attestors such as `git`, `material`, `product`, `sarif`, `sbom`, `slsa`
  and `vex`, and its factory returns `ErrAttestorNotFound` for an unknown
  type), and `witness verify` evaluates signed attestation collections
  from trusted functionaries rather than a standalone Statement. Read the
  variant as "a predicate URI under the `witness.dev` namespace". Anyone
  who needs `witness verify` to consume the bundle has to test a recipe
  first; the `statement --help` text says the same.
- **`slsa-provenance` changes the label, not the body.** A policy that
  keys only on `predicateType == https://slsa.dev/provenance/v1` accepts
  the statement as build provenance although the predicate is the bundle,
  with no `buildDefinition` or `runDetails`. A tool that reads those
  fields will not find them. Use the variant only where the consumer is known to accept
  the bundle under that URI, never as a substitute for real SLSA
  provenance in a provenance-gated deployment.

## Amendment 2026-12-24 — `witness` and `slsa-provenance` are deprecated

Both values are still accepted and write the same bytes. From 4.4.0,
`statement` warns when one of them is used. Do not follow the use cases
that this ADR gives for them:

- **`slsa-provenance`.** SLSA requires `buildDefinition` and `runDetails` in
  a predicate of [this type](https://slsa.dev/spec/v1.2/build-provenance),
  and the bundle has neither. An artifact attested with `actions/attest`
  under this type passes the predicate type check of
  [`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify),
  because this is the type it expects by default, and that check does not
  look for the two fields. The signature and the subject are still checked
  (read in the manual and the source of `gh`, not run).
- **`witness`.** Witness does not define this type. The URI does not resolve,
  and go-witness has no schema for it. go-witness finds attestations by the
  name of their collection and by the attestors in it, and the bundle has
  neither (read in the source at `c8087d9`; `witness verify` was not run).
  in-toto does not register types and relies on
  [URI namespaces](https://github.com/in-toto/attestation/blob/main/spec/v1/field_types.md#typeuri)
  to keep them apart, and `witness.dev` is not a namespace of this project.

Use `evidence-bundle` for the bundle and `svr` for the verdict. For build
provenance, use the one that your build platform signs.

The removal of the two values is not decided. It would be a breaking change,
so it needs the issue and the comment period that `GOVERNANCE.md` asks for,
and an ADR that supersedes this part of the decision.

## Amendment 2026-12-24: the `vsa` variant

`vsa` is the second variant whose predicate is not the bundle, and the first
whose subject is not the bundle either. It writes a SLSA Verification Summary
Attestation, `https://slsa.dev/verification_summary/v1`, from 4.4.0 on. What
differs from `svr`:

- **The subject is the artifact.** A VSA is found by the digest of a file, and
  the structural digest of the bundle is the digest of no file. The value is
  `release.artifact_digest`, which the operator gives to `run`. The collector
  does not hash the artifact and does not compare the digest with the subjects of
  the attestations in the bundle. The digest of the bundle and the ids of the
  waived controls are in an annotation of the subject.
- **`verifier.id` has a path and no version.** Verifiers compare the id as text,
  so a version in it would break every policy at each release. The path,
  `/release-verdict`, is what lets 4.3.5 and 4.3.6 recognise a wrapped VSA as
  their own output. The bare URL of the project would not. The id names the tool.
  Who ran it is known only from the signature.
- **`conditional` is `FAILED`.** The type has two results, and `PASSED` for a
  release with gaps would say more than the verdict does. The command warns,
  because the default gate lets that release through.
- **Waived controls are visible.** A release where every gap is waived is `ready`,
  so it is `PASSED`. `verifiedLevels` leaves the waived controls out, the
  annotation names them, and the command warns.
- **`policy.uri` is the RFC 6920 name of the catalog.** SLSA requires the field,
  and a custom catalog has no address. An address for the bundled ones would name
  a web page, and `policy.digest` would not match what it returns.
- **Fields that are left out.** `inputAttestations`, because the collector does
  not verify the attestations it reads; `dependencyLevels` and `slsaVersion`,
  because it states no SLSA level; and `verifier.version`, which SLSA has and the
  in-toto definition of the type does not, so a strict decoder refuses it.

`svr` does not change. Its follow-up about `policies` is possible since schema
2.1.0, which records the digest of the catalog, and is still not done, because it
changes the bytes of an output that exists.
