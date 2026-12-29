# Known limitations

This document spells out what the Secure SDLC Evidence Collector **does
not** do, where heuristics can produce false positives or false negatives,
and which scenarios require human interpretation on top of the bundle.
Publishing these limits up-front is part of the project's public
contract: the tool aims at traceable honesty, not marketing.

## 1 · Not a scanner

- The collector **does not scan source code, containers, or
  infrastructure**. It ingests the output of third-party tools.
- Rule selection, severity thresholds, and exploitability labels are
  decided by the upstream scanner. We never override them.
- If a scanner misses a vulnerability, the collector cannot synthesize
  it. Reference evidence is the signal, not the ground truth.

## 2 · SARIF classification heuristic

SARIF is a format, not a taxonomy. A single SARIF file may contain
multiple `runs` from different tools with overlapping intent (Trivy
exports vuln + secret + misconfig in one file; Snyk exports SAST + SCA
separately; Sonar exports a mix). The collector classifies each `run`
into exactly one `evidence_type` based on that run's own driver name,
and emits **one evidence record per run**.

- Until 3.x only `runs[0]` set the record's identity while the findings
  of every run were aggregated into it, so a merged
  semgrep+gitleaks+trivy file produced a single `sast_scan` and the
  release reported the secrets and SCA controls as *missing critical
  evidence* — with both scans supplied. Splitting per run removed that;
  exporting each scanner to its own file is no longer necessary, though
  it remains perfectly valid.
- **False-negative risk**: an unknown driver defaults to `sast_scan`.
  If the driver was actually a DAST tool, the `sast_scan` control is
  credited while `dast_scan` remains missing.
- Two known drivers are exceptions to that default, and their runs are
  skipped instead of being recorded as `sast_scan`. OpenSSF Scorecard SARIF
  (driver `Scorecard`) holds repository posture checks that no evidence
  type models. The collector's own gap log from `sdlc-evidence sarif`
  (driver `secure-sdlc-evidence-collector`) lists unmet controls, not scan
  results. A file holding only such runs is listed among the ignored
  artifacts; in a merged file the other runs are collected and the skip is
  logged as a warning. Before this, a Scorecard upload with no high or
  critical result satisfied SSDF-PW.7, and so did a gap log from an
  earlier ready release left in the artifacts directory.
- Mitigation: since `v1.1.1` every SARIF-derived record carries a
  first-class `evidence[*].classification` field with `confidence`
  (`high` / `medium` / `low`), `reason` (`driver_match` /
  `manual_override` / `fallback_sast`) and the original `driver_name`,
  so reviewers can see why the collector chose a label. Evidence
  records have no `rationale` field (only control evaluations do).
  Downstream consumers can filter or weight evidence by classification
  confidence, and a `fallback_sast` reason is a reliable signal that
  the underlying tool was unknown to the heuristic.
- IaC scanners (Checkov, KICS, tfsec, Terrascan, Snyk IaC, TFLint, Kubescape,
  KubeLinter and Hadolint) are classified as `iac_scan`. tfsec is matched by the
  driver name it writes, `defsec`.
  Until 4.2.0 Checkov was matched as a SAST tool, so a
  Terraform-only scan met SSDF-PW.7 at high classification confidence.
  Trivy's SARIF still cannot be split by finding class from its driver
  name; the native Trivy JSON route (§6b) does that.
- Each result is bucketed by its effective SARIF level (SARIF 2.1.0
  §3.27.10): the result's `level`, then `none` for a result whose `kind`
  is not `fail`, then the `defaultConfiguration.level` of the rule it
  references (by index, guid or id, in the driver or a `tool.extensions`
  entry), then `warning`. Semgrep, Gitleaks and KICS leave the result
  level out, so before 4.3.0 every one of their results counted as
  medium and an `ERROR` rule hit never failed the scan. A rule's numeric
  `security-severity` can raise the bucket (9.0 critical, 7.0 high, 4.0
  medium), never lower it. Invocation `ruleConfigurationOverrides` are not
  applied.
- A run whose invocation says `executionSuccessful: false` is recorded as
  `invalid` and cannot satisfy a control: the scanner itself says it did
  not complete. A run with no `results` array, or with error-level tool
  notifications, keeps its status but drops to `low` confidence and logs a
  warning. Semgrep 1.179.0, for one, writes `executionSuccessful: true`
  plus an error notification when a rule does not parse, then exits 2.
- A result whose every suppression is `accepted`, or carries no status (a
  `# nosemgrep` line), is not an open finding. It is counted in
  `metadata.suppressed_count` and named in the summary. `underReview` and
  `rejected` suppressions leave the result open.
- In a `secrets_scan` an open result is a detected secret unless its
  `kind` is `pass`, `notApplicable` or `informational`, which SARIF defines
  as no problem found. One detected secret fails the scan whatever its
  level. The counts keep the level the scanner reported. In a native Trivy
  report any finding of the secret class fails the scan.

## 3 · Evidence quality is shallow

The collector checks **presence**, not correctness.

- A SAST SARIF with **zero findings** still satisfies the `sast_scan`
  control — the control asks "was a scan run?", not "was the scan
  effective?".
- Attestations are validated against a Pydantic schema (shape,
  required fields, `extra='forbid'`) but the **content** of those
  fields is not audited. A `release_approval.yaml` naming `Approver:
  joe@example.com` is accepted at face value.
- Suppressions are visible only when the scanner writes them into its
  SARIF. From 4.3.0, a result whose suppressions are all `accepted`, or
  carry no status (a `# nosemgrep` line), is not counted as an open
  finding; the number of such results is recorded in
  `metadata.suppressed_count` and named in the evidence summary.
  `underReview` and `rejected` suppressions leave the result open. Up to
  4.2.0 a suppressed result was counted like any other. Code excluded
  before the scan (a `.semgrepignore` entry, for example) never reaches
  the SARIF, so the collector cannot see it. A scan in which every result
  was suppressed still passes; the count is the only signal.
- SBOM evidence carries a `metadata.cisa_2025_minimum_elements`
  presence map and a `metadata.cisa_2025_conformant` flag, checked
  against CISA's 2025 Minimum Elements for an SBOM (author, timestamp,
  supplier, component name, version, unique identifier, dependency
  relationships, hash, license, tool name, generation context). A
  component-level element is reported present only when **every**
  component carries it. This checks the SBOM's *shape*, not the
  correctness of the values — a component with a bogus license string
  still counts the `license` element as present.
- For CycloneDX 1.6/1.7, SBOM evidence also surfaces counts of ML-BOM
  components (`metadata.ml_bom`), CBOM cryptographic assets
  (`metadata.cbom`), and `declarations.attestations`
  (`metadata.cyclonedx_attestation_count`) — added only when present, so
  a classic dependency SBOM stays byte-identical to pre-1.7 bundles.
  These are presence/count signals, not a validation of the ML, crypto,
  or attestation content.
- CycloneDX writes a VEX, a CBOM and a declaration of conformance in the
  format of an SBOM, and SPDX 3 a VEX. From 4.4.0 such a file is not an SBOM
  when it lists no software: its `sbom` record has the status `unknown`,
  which satisfies no control, and the log names the file. `enrich` and `vex`
  still read its CVEs. A VEX that lists the affected components, or a CBOM
  that lists libraries, looks like an SBOM, and counts as one. So does an SBOM
  with no components, which is what a tool writes for a project with no
  dependencies.
- SPDX 3.0.x JSON-LD documents (a `@context` + `@graph` of typed
  elements, rather than the 2.x `packages[]` shape) are detected and
  ingested; their AI / Dataset / Security profile element counts surface
  as `metadata.spdx_profiles`. The legacy CISA 2025 presence check above is
  shaped for SPDX 2.x / CycloneDX and is **not** applied to SPDX 3.0
  documents. The CISA 2026 map is applied to SPDX 3.0, but most of its
  elements report `unsupported_mapping`.

### CISA 2026 and AI SBOM mappings (since 4.0.0)

The new CISA 2026 map covers 17 elements with explicit unsupported states.
AI-bearing SBOMs also have 50 G7 presence states. Both are project mappings;
neither verifies accuracy, completeness, signatures or regulatory compliance.
SPDX 3 mappings are partial. Legacy 2025 fields remain for compatibility.
See [migration and limits](evidence-profile-migration.md) for CRA operator
context, CR26 source versions, catalog changes and output-lock recovery.

## 4 · Control catalog is small on purpose

- The default catalog has **13 controls** focused on widely supported
  SSDF + OWASP SAMM practices plus four org-internal controls.
- It is **not** a full SSDF implementation (PS.1, PS.3-partial, PW.2,
  PW.5, PW.6, RV.* are out of scope). Custom catalogs via `--catalog`
  are the supported extension point.
- Criticality decides the verdict. A gap on a `critical` control makes
  the release `not_ready`; a gap on any other control, `high` included,
  makes it `conditional` at worst. In the default catalog the scanner and
  test controls are `high`, so a release with no SAST, SCA, secrets or test
  evidence but every critical control met is `conditional`, which exits `0`
  under the default `--fail-on not_ready`. The bundled
  `catalog-fedramp-cr26` has only `high` controls, so it never returns
  `not_ready`. Use `--fail-on conditional` when those gaps must block.

## 5 · SCM coverage

- GitHub is reachable from the CLI (`run --pull-request` and
  `--workflow-run`). GitLab merge requests and pipelines are read only
  through the `GitLabCollector` Python API; no CLI option, Action input or
  GitLab component input uses it. Azure DevOps and Bitbucket collectors are
  not implemented and not scheduled; they are listed in
  [Discussion #188](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/discussions/188)
  as built on demand.
- GitHub code review reads every page of REST `/pulls/:n/reviews` and
  keeps each reviewer's latest decisive review (`APPROVED`,
  `CHANGES_REQUESTED` or `DISMISSED`; `COMMENTED` and pending reviews do
  not change a decision). An approval counts only when that latest review
  is `APPROVED` and its `commit_id` equals the PR head SHA. Commit dates
  are never consulted, because the author sets them. The evidence passes
  when the counted approvals reach the required number and no reviewer's
  current decision is a change request. Approvals on an older commit
  appear as `stale_approvals` in the evidence metadata, alongside
  `head_sha` and `changes_requested`. The metadata key
  `last_approval_after_last_commit` keeps its name and now means "at
  least one counted approval is on the head commit".
- An approval counts only when its author can write to the repository, as in
  the rule of GitHub for a required review. The others are counted in
  `ineligible_approvals`. GitHub answers this only to a caller with a token.
  Without `GITHUB_TOKEN`, or when GitHub does not say, the approvals are in
  `unverified_approvals`. When they would decide, the review is `unknown`,
  which meets no control.
- GitHub says who can write now, not who could at the time of the approval.
  The approval of an account that lost its access since then no longer
  counts, and in an archived repository no approval does. Collect the
  evidence when you make the release.
- A change request blocks the review whoever made it. A maintainer can
  dismiss it on GitHub.
- `--pull-request auto` reads the one merged pull request whose merge commit
  or last commit is the release commit. It says nothing about the other
  changes of the release. A tag on an earlier commit of a pull request finds
  none, because the approval is for the last commit. Open pull requests are
  left out, because anyone can open one with that commit, and in a fork so are
  those of the parent repository.
- The rules of a protected branch and CODEOWNERS are not checked. The
  required count is the number of still-requested reviewers, with a floor
  of one.
- GitLab does not bind an approval to a commit in its REST API, so a
  commit-bound rule like GitHub's is not possible there. The collector
  compares the latest approval timestamp in `/merge_requests/:iid/approvals`
  with the time GitLab recorded the MR head (`sha`) as a diff version
  (every page of `/merge_requests/:iid/versions`), never with commit
  dates. If the approvals response carries no timestamp, or no version
  matches the head, the review does not pass. The approval count is
  GitLab's own `approvals_required - approvals_left`. Turning on the
  project setting that removes approvals when commits are added gives the
  strongest guarantee; the collector does not read that setting.
- Paged lists are read through their `Link: rel="next"` headers up to 50
  pages of 100 items. Past that cap, or when a next link points to a
  different host than the configured API, collection stops with an error
  instead of deciding on a partial list.
- Code-review evidence from providers without reviewer metadata (e.g.
  signed-off-by on plain git) is not parsed; supply a
  `code_review.yaml` attestation instead.
- Workflow-run evidence passes only when the run concluded with
  `success`. A GitHub run that is queued or in progress (no conclusion
  yet), or that ended `skipped`, `neutral`, `action_required` or `stale`,
  is recorded as `unknown`, and so is a GitLab pipeline that is
  `created`, `pending`, `running`, `manual`, `scheduled` or otherwise
  unfinished. Failure-like conclusions (`failure`, `timed_out`,
  `cancelled`, `startup_failure`; GitLab `failed`, `canceled`, `skipped`)
  are `failed`. Neither satisfies a control such as OSPS-QA-03.01.
  Consequently, passing the id of the run that is executing the collector
  (for example `${{ github.run_id }}` from the same job) can never satisfy
  the control: that run is in progress when it is read. Pass the id of a
  run that has already finished, such as the CI run of the released
  commit.
- A workflow run or GitLab pipeline is bound to the commit it ran on. When
  its `head_sha` (GitLab `sha`) is not the release `--commit-sha` (an
  abbreviated SHA matches by prefix), the run is recorded as `unknown`
  whatever its conclusion, the summary names both commits, and
  `metadata.release_commit_match` is `false`. A run whose payload reports
  no SHA is not compared (`release_commit_match` is `null`).
- Pull and merge request evidence is not bound the same way, because a
  release is usually a later commit that contains the merge, and equality
  cannot tell that apart from an unrelated PR. `metadata.release_commit_match`
  records whether the PR head or merge (or squash) commit is the release
  commit, and the summary says so when it is not, but the verdict is
  unchanged.

## 6 · DAST coverage

- The ZAP parser reads ZAP's JSON baseline/full-scan reports. Nuclei,
  Burp XML, Wapiti, and ZAP's automation framework output are not
  parsed.
- If a release's DAST evidence is a screenshot or a PDF, it must be
  attested via `dast_scan` in `generic_attestation.yaml` with a link.

## 6b · Native Trivy JSON

- Pinned to `SchemaVersion: 2`. Trivy publishes **no JSON Schema** for
  this format (aquasecurity/trivy discussion #7552), so the version field
  is the only compatibility signal there is. Another version fails with a
  diagnostic rather than being parsed under version-2 assumptions.
- `Results[].Class` drives the mapping: `os-pkgs` and `lang-pkgs` become
  `sca_scan`, `secret` becomes `secrets_scan`, `config` becomes
  `iac_scan`. Note the class is literally **`config`** — "misconfiguration"
  is what the format is called in prose, not in the report.
- `license`, `license-file`, `custom` and `unknown` classes are read past.
  No evidence type in the bundle means what they mean, and inventing one
  would be worse than declining.
- An **empty** result class produces no evidence at all, rather than a
  passing one. "Trivy found no secrets" and "Trivy was not asked about
  secrets" are different claims, and the report cannot tell them apart.
- A clean report, which Trivy writes without a `Results` key, produces no
  evidence, for the same reason. From 4.3.0 it is recognised as a Trivy
  report; up to 4.2.0 it was listed among the files that matched no
  parser. A clean report of another commit than the release is a collection
  error, because there is no evidence to record the commit in (see §26).
- The dependency and `config` classes fail on a critical or high
  finding. From 4.3.0 the `secret` class fails on any finding, whatever
  its severity, because every entry is a detected secret; the counts keep
  the severity Trivy reported. Up to 4.2.0 a report holding only medium,
  low or unknown-severity secrets passed.
- Misconfigurations whose `Status` is `PASS` (present when Trivy runs with
  `--include-non-failures`) are not counted as findings.
- Only the dependency lane carries `cve_ids`. Secret rule ids and
  misconfiguration check ids are not CVEs and are never fed to EPSS/KEV
  enrichment as if they were.

## 6c · GitLab Security Reports

- A JSON file is read as a GitLab Security Report when its `version` has
  major 15, it has a `vulnerabilities` array, and `scan.type` is `sast`,
  `secret_detection`, `dependency_scanning`, `container_scanning` or
  `dast`. The file name plays no part, as in GitLab itself. Other scan
  types (API fuzzing, coverage fuzzing, cluster image scanning) and other
  schema majors are listed among the files that matched no parser.
- `sast` becomes `sast_scan`, `secret_detection` becomes `secrets_scan`,
  `dependency_scanning` and `container_scanning` become `sca_scan`, and
  `dast` becomes `dast_scan`. Container scanning shares `sca_scan` with
  Trivy's `os-pkgs` results; there is no container evidence type.
- The schema has no type for infrastructure as code. The IaC scanning template of
  GitLab runs KICS and writes a `sast` report, and `checkov -o gitlab_sast` writes
  one too. A `sast` report from a scanner in the IaC list of §2 becomes `iac_scan`.
- Checkov writes the severity `Unknown` there when it has none for a check, and an
  `Unknown` finding does not fail the scan. Its SARIF gives the same check the level
  `error`, which does.
- One report is one evidence. An empty `vulnerabilities` array is a passed
  scan: unlike a Trivy result class, `scan.type` states which scan ran.
- `scan.status: failure` makes the evidence `invalid`. In a secrets scan any
  finding fails it, whatever its severity; otherwise a critical or high
  finding fails it. Severities are counted as reported, and a word outside
  the schema's list counts as `unknown`.
- `cve_ids` come only from identifiers typed `cve`. The top-level `cve`
  field of a finding is a location key in SAST reports and is not used.
- Vulnerability flags (such as GitLab's likely-false-positive flag),
  remediations, dependency lists and `scanned_resources` are not read. A
  flagged finding still counts.
- Checked against reports from GitLab's `semgrep:6`, `secrets:7`,
  `gemnasium-python:6`, `container-scanning:8` and `dast:6` analyzer images
  (`tests/fixtures/real/gitlab/`). No capture of a failed scan exists: an
  analyzer that cannot run usually writes no report, which leaves the
  control missing.

## 7 · Signing verification

- The collector records `artifact_signature` **presence** (a file
  exists and declares the signed digest). It does **not** verify the
  signature against a key or an identity.
- Verification of cosign keyless signatures is expected upstream (for
  example in the `publish-pypi.yml` workflow or on the consumer side). The
  project's own release workflow signs its artifacts; downstream
  consumers still need to run `cosign verify-blob` themselves.
- The same boundary applies to every in-toto attestation the collector
  ingests — SLSA provenance, VSA, and release attestations. A DSSE
  envelope or Sigstore bundle is *decoded*, never *verified*: the
  signature and the verification material are read past, not checked.
- In particular, an in-toto **release attestation** states no issuer of
  its own. The only identity in the file lives in the Sigstore
  verification material, and treating that as authoritative would be
  signature verification. The normalized evidence therefore records
  `producer = "in-toto-release-attestation"` — the format that was read —
  rather than naming an organization the collector did not authenticate.

## 7b · in-toto predicates the collector does not model

- An in-toto Statement whose `predicateType` has no dedicated parser is
  ingested as a `generic_attestation` with status `unknown`, and the
  collector logs a warning naming the predicate. It is **recorded, not
  interpreted**: no verdict is derived from it, and it satisfies no
  control on its own. This is deliberate — before it existed, such a
  Statement was dropped with no trace at all.
- Predicates that *are* modelled: SLSA provenance, SLSA VSA, the release
  predicate, `svr/v0.2`, `test-result/v0.1`, `vulns/v0.2`, and an SBOM under
  `https://cyclonedx.org/bom` or `https://spdx.dev/Document`, with or without a
  version after it.
- An SBOM in an attestation counts as the same SBOM in a file does. The subject of
  its record is the first subject of the Statement, and the summary says that the
  attestation was not verified. Nothing compares the subject with
  `--artifact-digest`, so the SBOM of another artifact, such as a base image,
  counts too, as it does when it is a file. That is why `vex` does not take the
  `analysis` of a vulnerability from such an SBOM.
- A VEX, a CBOM or a CycloneDX declaration can come under the predicate type of an
  SBOM. One that lists no software stays a generic attestation, and the warning
  gives the reason. A VEX that lists the affected components, or a CBOM that lists
  libraries, looks like an SBOM, and counts as one.
- An attested SBOM is not found in these files:
    - the `attestations[]` response of a registry or of the GitHub API (see 7c), and
      the output of `gh attestation verify --format json`. The file that
      `gh attestation download` writes is read.
    - the bundle with a `base64Signature` that `cosign attest-blob --bundle` writes
      up to cosign 2. With `--new-bundle-format` its bundle is read.
    - a file whose name does not end in `.json` or `.jsonl`, such as `.sigstore`.
    - an attestation of an SBOM in SPDX tag-value or CycloneDX XML.
- A Statement this tool wrote is never evidence, whatever its predicate and
  whatever envelope it comes in, even when a signer put the whole file inside
  another Statement. It carries the bundle or the verdict of a release, which
  are conclusions, so counting it would let one release vouch for the next. It
  is recognised by content: a predicate with `bundle_id` and `bundle_version`,
  or a `verifier.id` under this project's URL. A file with nothing else is
  listed among the ignored artifacts; in a `.jsonl` or an
  `attestations` list the other entries are collected and the skip is logged as
  a warning.
- The VSA that `statement --predicate-type vsa` writes is about the artifact
  digest that the operator gave to `run --artifact-digest`. The collector does not
  hash the artifact. It does not compare the digest with the subject of a
  provenance, an SBOM or another attestation in the bundle either, so a `PASSED`
  document can name an artifact that none of the evidence is about.
- The `verifier.id` of that VSA names this tool and not who ran it. Accept it only
  together with one signer that you expect.
- A `PASSED` VSA can have no control in `verifiedLevels`, because a release where
  every control was waived is `ready` too. The waived ones are named only in the
  annotation of the subject.
- `enrich` can change the verdict of a bundle, and `timeVerified` in a VSA made
  after it is still the time of the evaluation.
- A DSSE-wrapped or Sigstore-bundled **VSA** also lands here rather than
  in the dedicated VSA parser, which reads raw Statements only. The
  evidence survives, but with less detail than an unwrapped VSA.

## 7c · Package-registry attestations

- PyPI (PEP 740) and npm attestations are read **from a file you saved**.
  The collector never calls a registry: no network access, no tokens, and
  the same workflow you already use for `gh attestation download`.
- What is recorded is the *envelope of publication* — which registry,
  which `publisher.kind`, and the predicate types the bundle carries. The
  embedded predicates are **not** each turned into separate evidence, so
  a SLSA provenance inside a PyPI provenance object does not currently
  satisfy build-provenance controls on its own. Save the provenance
  attestation separately if you need that.
- `publisher.kind` is recorded as the open string PEP 740 defines it to
  be, never mapped to a closed set.
- Only the *names* of `publisher.claims` are kept, not their values:
  claim values are publisher-specific and can carry repository, ref and
  workflow detail that should not land in a shareable bundle by default.
- When npm's declared `predicateType` disagrees with the Statement inside
  the signed DSSE payload, the **payload wins**. The declared field sits
  outside the signature, so trusting it would let unsigned registry
  metadata relabel an attestation.
- The `attestations[]` envelope is **not unique to npm** — GitHub's
  `GET /repos/{owner}/{repo}/attestations/{digest}` returns the same shape.
  npm states `predicateType` beside each bundle and GitHub does not, so
  that is the discriminator. Without it the evidence records
  `registry: unspecified-registry` rather than guessing: `producer` is what
  a reviewer reads to answer "who asserted this", and naming the wrong
  registry there is worse than declining to name one. The embedded
  predicate types are surfaced either way.
- A GitHub attestation saved this way is therefore recorded as a
  *publication envelope*, not as full SLSA provenance. To get the builder
  identity, build type and invocation extracted, save the bundle with
  `gh attestation download` — that shape routes to the provenance parser.

## 8 · Determinism boundaries

- Bundle JSON is deterministic for a fixed set of inputs **after
  stripping** four per-run timestamp fields: `generated_at`,
  `evaluated_at`, `collected_at`, and the release-unique `bundle_id`.
  Those four fields intentionally change per run; everything else
  (including `evidence_id`, which is derived from a SHA-256 of the
  input artifact and context, not from a random UUID) is stable.
- So the digest that `verify` and `statement` use says nothing about those four
  fields. A bundle with other dates or another `bundle_id` matches the same
  `--expected`. Read the date of a verdict from a signed statement, whose
  predicate has it. To pin every byte, use the SHA-256 of the file
  (`sha256sum bundle.json`) or sign the file.
- File iteration order depends on the filesystem. The collector sorts
  paths before ingestion, so Linux and Windows should produce the same
  bundle — the `test_sample_release_bundle_is_stable_across_artifact_reorder`
  regression test catches drift if this ever changes.
- Catalogs and attestation files are hashed as raw bytes, so the same
  YAML saved with CRLF line endings gives a different `catalog.sha256` or
  different evidence ids, and a different structural digest, than the LF
  copy. A repository checked out on Windows with
  `core.autocrlf=true` (the Git for Windows default) and on Linux can
  therefore pin different digests for identical content. Add
  `*.yaml text eol=lf` and `*.yml text eol=lf` (or `* text=auto eol=lf`,
  as this repository does) to `.gitattributes` so every runner sees LF.
- Input paths are recorded as they were given, so `artifacts` and
  `../repo/artifacts` give two digests for the same files. Pass the same
  relative path on every machine, or `--artifact-root` with the full path of the
  repository, which records both as `artifacts/...`.
- Output files are written with LF line endings on every platform.
  Before 3.0 they were written in the platform's default text mode, so
  a bundle produced on Windows differed from the same bundle produced
  on Linux in every single line ending. The structural hash is computed
  over parsed JSON and was never affected, but "byte-for-byte identical
  output" only became true across operating systems here.

## 9 · Performance envelope

- Individual artifact hard cap: **25 MB**. A control catalog and a CISA KEV
  feed have the same cap, and an EPSS feed has 50 MB once decompressed.
  `bundle.json` and the file that `collect` writes have none: they hold many
  artifacts, so they can be larger than any of them.
- No concurrency inside a single `run`; a 100-artifact bundle is
  processed serially. Benchmarks on the sample and lab fixtures finish
  under 2 s; releases with hundreds of SARIF files will take longer.
- No streaming mode: every artifact is parsed into memory and held
  until export. Very large bundles may need a catalog split.
- Attestations and waivers are read as YAML, also when they are JSON, and the
  YAML reader is slow on dense data. An attestation of 1.1 MB that held one
  long list took 15 seconds, and grew to 7.5 MB in the evidence file, because
  `metadata` is copied into the bundle. A file over 1 MB is still read, with a
  warning in the log. Keep the report in `--artifacts-dir` and name it in the
  attestation.

## 10 · Out of scope for vulnerability reports

The project has no paid bug bounty. These are out of scope for security
reports (see `SECURITY.md`):

- issues in third-party SARIF / SBOM parsers we call,
- DoS that requires privileged filesystem access,
- missing security headers in the `summary.html` artifact when served
  outside the tool's default invocation.

## 10b · The bundle carries the identifiers you put in it

A bundle is meant to be shared — with an auditor, a customer, a regulator — and
it repeats back whatever identifies people in the evidence you fed it. In the
shipped sample that is five distinct values: the `approver` on a waiver, the
`approver` on a release approval, the `author` on PR metadata, and the
`reviewers` on a code review. The waiver approver also appears in `report.md`
and in the `summary.html` exceptions table, so it reaches the two files a
reviewer actually opens.

None of this is accidental. A waiver without an accountable approver is not
worth recording, and the model requires the field. But three consequences are
worth knowing before you decide what to type into it:

- **It is published.** The tool has an explicit control for keeping filesystem
  paths out of a shared bundle (`--artifact-root`) and no equivalent for these.
- **It is signed.** The release pipeline signs the bundle with Sigstore, which
  binds a named person to "I approved waiving this control" in a form that is
  tamper-evident and meant to be durable. That is the point for an audit trail;
  it is also a stronger and more permanent link than someone writing a YAML file
  is likely to have in mind.
- **It is inside the structural hash.** Editing it later invalidates
  `verify --expected`, so it is not something you remove after the fact.

If your policy needs the accountability without the personal identifier, record
a role or a ticket reference (`security-review-board`, `RISK-4471`) rather than
an individual's address. The tool treats the field as an opaque string and does
not care which you choose.

## 10c · `pack` copies files as they were collected

`pack` leaves out the reports that say they can quote a secret: a secret scan that
is not clean, a rule about secrets with a result, a failed JUnit case about secrets,
and results from an unknown scanner. It also leaves out an attestation of a type that
it does not know, and a file that the collector could not read in full. A result that
somebody accepted counts too, because the report still quotes it. `pack` reads each file
again to decide this, so the version that made the bundle does not matter.

`pack` looks for these words, in upper or lower case, in the id, name, title, tags and
CWE of a rule. In a JUnit report it looks in the name and class of a case that failed,
in the name of its suite, and in the type and message of the failure.

- `secret`, `credential` or `password`;
- `hardcoded`, `hard-coded`, `encoded` or `detected`, and then `key`, `token` or
  `value` in the next 60 characters;
- `token` and then `exposed`, or `key` and then `plaintext`, at the same distance;
- `sensitive` right after `no`, `contain`, `contains`, `with` or `defines`;
- `CWE-259`, `CWE-321` or `CWE-798`;
- `AWS-0122`, the Trivy check for secrets in user data. Its title is about disk
  encryption.

An attestation can have a report inside, in any format, and `pack` does not look for
one. It goes by the predicate type. It packs these, and leaves out any other:

- build provenance and verification summaries of SLSA;
- `release`, `svr`, `test-result` and `vulns` of in-toto;
- SBOMs in SPDX or CycloneDX, and OpenVEX documents;
- the publish attestations of PyPI and npm.

In a GitLab report, `pack` also knows every scanner that has GitLab as its vendor. The
collector knows a garak report by the name of the file, so JSON that garak did not write
counts as results of an unknown scanner when it has such a name.

It never looks for a secret in the text of a file, so these go in:

- **A secret under a rule that has none of those words.**
- **A secret in a finding about something else.** Checkov SARIF has the whole resource
  block, and Trivy JSON has the lines of each misconfiguration. A database without
  logging is a finding about logging, and its block can have a password.
- **The environment of a container image.** Trivy JSON of an image has the image
  configuration in `Metadata.ImageConfig`, with the value of each `ENV`. A token
  set there is in the report even when Trivy finds no secret.
- **Build arguments and by-products.** A build provenance can have the value of each
  argument, and a log of the build.
- **The output of tests.** Reports of ZAP, JUnit and other test tools can have
  requests, responses and output, and `pack` does not read them for this.

It can also leave out a file that has no secret in it. A scanner that masks the
values still names the rule, and a rule about a password policy or a secret store
has the same words. So does a failed test of a password form. An attestation of a type
that `pack` does not know can be the result of a policy check. The line that the
collector could not read can be a message of `cosign`. After you read the file, pass
`--include` with its path.

A finding named by the id of an advisory (`CVE-`, `GHSA-`, `PYSEC-`, `GMS-`, or one of
Snyk such as `SNYK-PYTHON-REQUESTS-72435`) is not taken as a rule about secrets. Its
title is about a flaw in a package, not about a secret in your code.

`tar.exe` of Windows skips a file whose name has letters outside the code page of
the system, and exits `1`. `python -m tarfile` extracts it. On Windows, two files
whose names differ only in case become one, and no file can have a colon in its
name. Extract such an archive on Linux.

The collector skips a file over 25 MB, so it is not in the archive either.
`collection_errors` in the bundle names it.

## 11 · Things the verdict does **not** imply

- `ready` does **not** mean "legally compliant with SSDF / PCI-DSS /
  SOC 2 / ISO 27001". It means "every control in the active catalog is
  met, waived or not applicable, with no required or recommended evidence
  missing".
- `conditional` does **not** mean "ship at your own risk", and it does
  not mean only minor gaps remain. It means no critical control lacks
  required evidence, but a `high`, `medium` or `low` control lacks
  required evidence, or only recommended evidence is missing. A missing
  SAST or SCA scan in the default catalog is a `high` gap, so it gives
  `conditional`, which exits `0` under the default `--fail-on not_ready`.
  Review the gaps before promotion, or gate with `--fail-on conditional`.
- `not_ready` does **not** automatically mean "the release is
  broken". A critical control without evidence may also reflect an
  immature evidence pipeline rather than an unsafe release.
- A `waived` or `not_applicable` control is not a demonstrated one. In
  `oscal --kind assessment-results` only `met` becomes `satisfied`;
  waived and not-applicable findings are `not-satisfied` with a
  `not_satisfied_reason` property (`waived` / `not_applicable`). A waived
  finding also lists its `exception_id` values and links to an OSCAL risk
  with status `deviation-approved` that carries the justification,
  approver, reference and earliest expiry. Before this, both mapped to
  `satisfied`. The in-toto SVR and VSA statements likewise leave both out
  of the properties they assert.

## 12 · When results need human interpretation

- SARIF from a scanner run with `--severity=low` — the collector
  records it, but the release manager has to decide whether a
  low-severity-only run counts as a meaningful SAST check.
- Waivers (`exceptions/*.yaml`) that are expired vs. valid — the
  collector flags expiry but never decides whether the waiver should
  have existed. A waiver with no `scope` covers every application and
  release, and nothing limits how long one lasts. Both are accepted. `run`,
  `evaluate`, the reports and the `exceptions` commands point out a waiver
  that has no scope or lasts more than 92 days. The approver is text from the
  file, and nobody checks that this person exists or can approve.
- DAST coverage on an API release where only UI was scanned — the
  collector sees a `dast_scan`, not its coverage.

## 13 · Enriched bundles are not byte-stable across EPSS / KEV feed refreshes

- `sdlc-evidence enrich` writes EPSS / KEV signal into evidence.
  (There is no `run --enrich`; enrichment is a separate command run
  against an existing `bundle.json`.) The structural-hash gate
  deliberately captures `epss_feed_date`, `epss_model_version`, and
  `kev_feed_date` so a feed bump (or an EPSS model-version change)
  surfaces as drift.
- This means **the same source artifacts produce different bundle
  hashes on different days when enrichment is on**. That is the
  intent: drift in the EPSS feed is meaningful, not noise.
- If a downstream signer needs a single durable hash, sign the
  **base bundle** (the one written before `enrich` runs) and ship the enriched
  view as a separate, time-bound delta. The base bundle is
  byte-stable across runs on identical inputs.

## 14 · Risk-weighted verdict only downgrades

- Freshly collected evidence never carries EPSS / KEV data; only
  `sdlc-evidence enrich` attaches it, to an existing bundle. So
  `run --risk-mode epss-weighted` on its own cannot change the verdict:
  it records the mode and threshold in `summary.risk_assessment`, keeps
  the presence-based verdict, and says no intelligence was present.
- `sdlc-evidence enrich` then re-derives `release_status` and
  `risk_assessment` under the mode and threshold recorded in the bundle,
  starting from `risk_assessment.base_release_status`. Re-enriching with
  a newer feed reflects that feed. A bundle built with the default
  `--risk-mode off` keeps its verdict and summary unchanged by `enrich`.
- `enrich` also re-renders `report.md` and `summary.html`, which name the
  digest of the bundle, with the same renderers
  `run` uses, written together with the bundle (all or nothing). In
  place, the reports that exist next to the bundle are overwritten. With
  `--output` in another directory, each report is written next to the
  output only if the input bundle's directory had it; no report is
  created out of nothing. With `--output` as a different file in the
  input's own directory, the reports there still describe the input
  bundle, so they are left alone. When the verdict changed, a
  warning says so (`reports_left_alone` under `--json-logs`). A bundle that is
  itself named `report.md` or `summary.html`, on either side, is never
  treated as a report or overwritten by one.
- With only one feed, the source that was not supplied is not read as a
  clean result. Each CVE keeps that source's intelligence from an
  earlier enrichment (KEV counts and flags without `--kev-feed`, EPSS
  scores and the whole earlier ranking, not cut to the current
  `--top-risk-limit`, without `--epss-feed`). On a first enrichment the
  record is marked `kev_consulted: false` or `epss_consulted: false`, and
  the risk rationale says the source was not consulted instead of
  claiming that no exploitable CVE exists.
- Every KEV-listed CVE is recorded in `kev_cve_ids` (and
  `kev_ransomware_cve_ids`), independently of the EPSS-ranked
  `top_risk_cves`, and carried forward when `--kev-feed` is not given.
  `vex` reads them, so a KEV CVE that has no EPSS score, or drops out of
  the top list on an EPSS-only refresh, is still emitted as `affected`.
- A CVE that the EPSS feed has no record of is not a CVE with a low score.
  `enrich` prints how many there are and names the first five, and
  `enrich_completed` has the count in `cves_without_epss`. The bundle does not
  carry it yet: such a CVE is only absent from `top_risk_cves`.
- Prefer the `.csv.gz` that FIRST publishes: a cut one is refused. A plain CSV
  has no end marker. One cut in the middle of a line gets a warning, and one cut
  between two lines looks complete, so check `cves_without_epss`.
- Under `--profile cra-2026`, `global_exploitation_signal` is
  `unavailable` whenever KEV or EPSS was not consulted and neither gives
  a positive signal.
- `enrich` with neither `--epss-feed` nor `--kev-feed` consults no
  source, so it leaves the bundle unchanged (copying it to `--output`
  when given), prints a warning, and keeps the prior intelligence and
  verdict. It never turns "no feed" into a clean assessment.
- For a bundle built with `--profile cra-2026`, `enrich` also recomputes
  each record's `metadata.cra.global_exploitation_signal`, which `run`
  could only set to `unavailable`.
- `enrich` exits `0` whatever the verdict. To gate a pipeline on the
  risk-weighted verdict, read `summary.release_status` from the enriched
  bundle, or pass its evidence (`{"evidence": [...]}`) to
  `sdlc-evidence evaluate --risk-mode epss-weighted`, which turns the
  verdict into an exit code like `run` does.
- The KEV rules apply to every KEV-listed CVE on the evidence, including
  one with no EPSS record or one ranked below `--top-risk-limit`: the
  per-evidence `cves_in_kev_count` / `cves_known_ransomware_count` act as
  a floor under what `top_risk_cves` shows. High-EPSS CVEs ranked below
  the limit are not counted one by one, so `high_epss_cve_count` is a
  lower bound; the verdict is unaffected because one is enough.
- The mode can only make the verdict **worse** (`ready` →
  `conditional` → `not_ready`). It will **never** promote a
  `not_ready` base verdict to `ready` just because the present CVEs
  happen not to be exploitable. Missing required evidence is its own
  gap and must be addressed at the evidence layer, not waved away.
- A CVE on evidence marked `reachability.status == "not_reachable"`
  is removed from the exploitable count. The collector trusts the
  upstream reachability tool; it does not second-guess the verdict.

## 15 · Reachability is not re-derived by the collector

- The `Reachability` field is populated by external tools
  (CodeQL reachability, Endor Labs, Semgrep Pro, manual review).
- The collector records `status` (`reachable` / `not_reachable` /
  `unknown`), `source`, and `method`. It does NOT compute
  reachability and will NOT contradict an upstream verdict, even
  when the data looks wrong.
- `unknown` is treated as "could be exploitable" in risk weighting
  so a missing reachability tool cannot silently suppress a real
  signal.

## 16 · Multi-VEX consumer trusts the upstream verdict

- `sdlc-evidence vex --consume <file>` merges external VEX
  (OpenVEX, CycloneDX VEX, CSAF) into the bundle-derived statements.
- A statement is matched by CVE id. When the source names the vulnerability in
  another way, as `govulncheck` does, the CVE ids come from OpenVEX's `aliases`
  or CycloneDX's `references`. A statement with no CVE id at all, or with a
  status OpenVEX does not have, cannot be used. The console names it and
  `vex_emitted` counts it in `rejected`.
- The merger **does not validate** that the consumed VEX file was
  signed or that the source is authentic. Pipelines that need that
  guarantee must verify signatures before piping the file into
  `--consume`.
- A consumed statement applies only when it names a product of this
  release: the bundle's own `pkg:generic/<repository>@<release>` id or an
  identifier passed with `--product` (a purl, CPE, CycloneDX ref or CSAF
  product id; CSAF ids are also resolved to the purl or CPE in the
  product tree, including relationship products). A versionless purl
  covers every version of the package with the same
  qualifiers and subpath; a statement for another version, or for the
  same package from another repository (`?repository_url=`), does not
  apply. Other identifiers match only exactly. A CycloneDX `affects`
  entry with a `versions` array names only its explicit versions whose
  own status agrees with the analysis (`unaffected` for `not_affected`
  or a fix, `affected`, the default, for an exploitable finding); a
  version `range` is not evaluated, and neither is `versions` on a
  plain bom-ref, so such an entry names no product; a versioned purl
  ref applies only when `versions` lists that version. Purls are compared
  with their qualifiers sorted and their versions percent-decoded. With
  more than one `--consume` file, CSAF product ids and CycloneDX bom-refs
  are not matched (they are unique only inside their own document); name
  the release by purl, CPE, URN (such as a CycloneDX BOM-Link) or
  absolute IRI instead. CycloneDX bom-refs are resolved to the purl or
  CPE of the component they point at, with the component's `version`
  added to a versionless purl. A CSAF vulnerability yields one statement
  for the products that share a status and the reason for it. Statements
  that name no release product, including those that name no product at
  all, are skipped and listed in a warning. Matching on the CVE id alone
  let a VEX for an unrelated package silence a CVE the release carries.
- The document never gives a reason its source did not give. OpenVEX asks for
  one with `not_affected`: the justification of the source, or its text in
  `impact_statement`. CycloneDX justifications are translated into the five
  OpenVEX ones, with the original in `status_notes`, and CSAF `flags` already
  use them. When there is no such justification, the text comes from OpenVEX's
  `impact_statement`, CycloneDX's `detail` or the CSAF threat of category
  `impact`, and without any text the statement says
  `The source gives no justification.` The same holds for `affected`, which
  needs an `action_statement`: it comes from OpenVEX, from CycloneDX's
  `recommendation`, `workaround` or `response`, or from the first CSAF
  remediation of the product.
- `status_notes` has the name of the consumed file, without its folder. The
  author of that file is not read, and the merged document does not name them.
- Conflict policy (`first-wins`, `last-wins`, `fail`) decides what
  happens when sources disagree. The bundle is one of the sources, and
  `under_investigation`, its statement for most CVEs, counts: `first-wins`
  keeps it, and `fail` stops at a supplier that says anything else. The console
  and the event say how many consumed statements are in the document (`applied`)
  out of those about this release (`consumed`). `fail` is the right choice when an
  unexpected disagreement is itself a finding. Under `fail` a conflict
  exits `3` and writes no document, the same code and event (`vex_failed`)
  as an unreadable bundle. Tell them apart by the event: a conflict carries
  a `policy` key and a reason starting with `VEX merge conflict:` (see the
  [JSON logs event reference](json-logs.md)).
- SPDX VEX is deferred (low industry adoption) and not scheduled.
- Exceptions waive controls, not CVEs. The bundle-derived document marks a
  CVE `not_affected` only when a waiver actually applies to it: the
  exception is in force for the bundle's application, release and clock;
  the bundle records it in `exception_refs` on a `waived` evaluation of the
  control the exception names; and the CVE is reported by evidence whose
  type is among that control's `missing_required_evidence_types`, the
  evidence the waiver stands in for. Every other exception leaves the CVE
  as it would be with no waivers (`under_investigation`, or `affected`
  when CISA KEV lists it). Examples: a waiver of `ORG-REL-ROLLBACK` never
  touches a CVE; a waiver listed on a `met` control waived nothing; a
  control waived for a missing SBOM does not cover CVEs from a passing SCA
  scan, or from a VEX in `--artifacts-dir`. An applied waiver keeps its
  precedence over KEV and over CycloneDX inline analysis. Its text is the
  `impact_statement`, with no `justification`, because accepting a risk says
  nothing about where the code is. There is no per-CVE waiver field: waiving
  one CVE means waiving the control its evidence feeds, for the whole release.
- The output is reproducible. The clock is the bundle's `generated_at`,
  used for both `timestamp` and waiver validity, so a waiver that expired
  after the bundle was generated still counts, matching the verdict the
  bundle recorded. `@id` is a UUIDv5 over the application, repository,
  release, commit, timestamp and a SHA-256 of the statements, so two runs on one
  bundle are byte-identical and different statements (including after
  `--consume` merges) never share an id; `version` stays `1`. With `--author`
  the id also covers the author and `tooling`. Without it the id is the one that
  earlier versions gave, so two versions of the collector give one id to
  documents that differ in `tooling`.

## 17 · Watch daemon deferred, not scheduled

- The roadmap pairs the GUAC adapter with a ``sdlc-evidence watch``
  daemon (webhook receiver, durable cursor, delta bundles for
  continuous ATO). That subcommand is not scheduled, because it requires an optional ``[watch]`` extra (FastAPI +
  uvicorn + watchdog) and durable cursor persistence the
  file-first collector deliberately avoids.
- GUAC and regulatory profiles provide projections of supplied evidence;
  they do not establish authorization or reporting compliance. Watch remains
  deferred and is not part of the current delivery boundary.

## 18 · The optional API has no authentication

`pip install "secure-sdlc-evidence-collector[api]"` adds a FastAPI app,
`evidence_collector.api.app:app`, with five GET routes: `/healthz`,
`/version`, `/schema`, `/catalog` and `/plugins`. It has no authentication and
no authorization. Nothing it serves is secret, but the catalog and the plugin
list tell a visitor which controls gate your releases and what is installed.

The extra installs uvicorn, which starts it:

```sh
uvicorn evidence_collector.api.app:app --host 127.0.0.1 --port 8000
```

- Keep it on `127.0.0.1`, which is uvicorn's default, or put it behind a proxy
  that authenticates callers. Do not bind it to `0.0.0.0` on a host with a
  public address.
- `/docs` and `/openapi.json` are served only when `SDLC_EVIDENCE_API_DOCS=1`
  is set or the app is built with `expose_docs=True`.
- The collector does not refuse a public bind. That choice stays with whoever
  runs the server.

## 19 · Output locks are per file and advisory

Every write takes an exclusive `.<name>.lock` beside the file it replaces, and
fails with exit 3 if that lock already exists. Writers of different files in
one directory do not block each other. The lock is advisory, local to the
filesystem and unverified on network shares.

A process killed mid-write (`kill -9`, the OOM killer, a CI timeout) leaves its
lock behind. The next writer on the same machine takes it over and logs a
warning with the `pid`, `host` and `started` of the process that ended. It can
tell because a running writer also holds a lock of the operating system on the
file, which the system drops when the process ends.

The write exits 3, as if the other writer were running, when the lock

- was written on another machine, or in a container with another host name;
- was written by version 4.3.x or older;
- is on a filesystem without such locks;
- is empty, because its process was killed in the instant it created the file.

In these cases confirm that no sdlc-evidence process is still running, then
**delete only the lock file** named in the error.
Never delete the output files: if one is missing, the `.<name>~o??????` file
beside it holds the previous output and is restored by renaming it back. See
[migration and limits](evidence-profile-migration.md#output-locking-and-recovery).

The lock and the temporary file have longer names than the output they belong
to. On Windows with long paths off, where a full path has at most 259
characters, that leaves 237 for the full path of an `--output-dir` and 250 for
an `--output` file. Past that, the command exits 3 and says that the path is too
long.

## 20 · `report.md` escapes text the tool wrote as well

`report.md` passes free-text values through the same Markdown escaping
whether they came from an input file or from the collector itself. Control
names, rationales, gap descriptions, evidence references and the missing
critical evidence list are escaped like package names and waiver
justifications, so the raw file shows backslashes before `*`, `_`, `` ` ``,
`~`, `[`, `]`, `|` and `\`, and `&lt;`/`&gt;` for angle brackets. A rationale
reads `missing required evidence types model\_card` in the file, and a
Markdown renderer displays `model_card`. Scripts that grep or diff the raw
`report.md` must expect the escaped form; read `bundle.json` for the
unescaped values. Values inside code spans (control IDs, paths, digests) are
not backslash-escaped; only backticks and pipes are altered there.

## 21 · lm-eval results satisfy `AI-SAFETY-EVAL` on presence alone

- An lm-evaluation-harness report becomes an `ai_safety_eval` record
  with status `generated`, and `generated` satisfies a control. The
  parser keeps the raw per-task metrics in `evidence.metadata.tasks`
  but never judges them.
- Control catalogs select evidence types only. `ControlDefinition` has
  no threshold field (and rejects unknown keys), so no catalog,
  `catalog-ai.yaml` included, can say "toxigen accuracy must be at
  least X".
- Result: any parseable lm-eval output meets `AI-SAFETY-EVAL`, even one
  whose safety and bias scores are near zero. The control proves an
  evaluation was run and shipped with the release, not that the model
  passed it. A reviewer has to read the metrics and decide, or a
  pipeline step has to enforce its own thresholds on the raw report
  before the collector runs.
- Inspect logs differ only in that an errored, cancelled or unfinished
  run is recorded as `invalid`; a successful run is likewise accepted
  whatever its scores.

## 22 · OSCAL assessment results embed a minimal plan and no SSP

OSCAL links an Assessment Results document to an Assessment Plan
(`import-ap`), and the plan to a System Security Plan (`import-ssp`). The
collector produces neither of those as separate documents. `oscal --kind
assessment-results` embeds, base64-encoded in its back-matter, a minimal
OSCAL 1.1.2 assessment plan generated from the same bundle: the controls
evaluated and the catalog digest they were evaluated against. `import-ap`
resolves to that resource.

The collector has no system security plan and does not invent one. The
embedded plan's `import-ssp` points to a back-matter resource that says no
SSP is published and names the application and repository assessed; it is
not an SSP. Tools that resolve the full OSCAL chain (AR to AP to SSP to
profile and catalog) will stop there. If you need that resolution, supply
your own SSP and assessment plan and point `import-ap` at your plan.

## 23 · OSCAL control ids come from each control id alone

OSCAL control ids (the catalog's `controls[].id`, a finding's
`target-id`, and `control-id` under `reviewed-controls` in the
assessment results and in the embedded plan) must be NCName tokens and
unique within a document. The `oscal` command derives each token from
its own control id and nothing else:

- The id lower-cased with `.` replaced by `-`, when that is a valid
  NCName. Every id in the bundled catalogs takes this form, so their
  tokens are the ones earlier releases produced: `SSDF-PS.3` becomes
  `ssdf-ps-3`, `ORG-CODE-REVIEW` becomes `org-code-review`.
- Otherwise (`1`, `ORG:BUILD`, `custom control`) each character that is
  not a letter, digit, `-` or `_` becomes `-`, `control-` is prepended
  when the result does not start with a letter or `_`, and the first
  8 hex digits of the SHA-256 of the original id are appended:
  `ORG:BUILD` becomes `org-build-92a2db4b`, `1` becomes
  `control-1-6b86b273`.

A token therefore stays the same across catalogs, bundles and exports,
and an OSCAL profile that selects `org-build` keeps matching it.

Two different ids that differ only by letter case or by `.` versus `-`
(`ORG.BUILD`, `ORG-BUILD`, `org.build`) produce the same token. The
export then fails with exit code 3 and an `oscal_failed` error naming
both ids and the token, for example `Control ids 'ORG.BUILD' and
'ORG-BUILD' both map to the OSCAL control id 'org-build'`, and writes
no document. Rename one of the controls in the catalog.

**Behaviour change for custom catalogs.** Releases before 4.1.0
exported both under the same id, which OSCAL does not allow. 4.1.0
exported each with a hash suffix instead (`org-build-9b7a8e07`,
`org-build-33d2563c`). That made a token depend on the other ids in
the catalog: a catalog holding only `ORG.BUILD` exported `org-build`,
and adding `ORG-BUILD` silently renamed it, breaking every profile
that referenced `org-build`. A custom catalog with ids that differ
only by case or `.`/`-` now fails the `oscal` export until one of them
is renamed. The bundled catalogs contain no such pair, and their
tokens are unchanged.

In the assessment results, an evidence resource links to the artifact
(`rlinks`) only when its `artifact_uri` is an absolute URI as defined by
RFC 3986 (scheme, then authority and path, query and fragment, each
with its allowed characters and `%XX` escapes; a port above 65535 is
refused too) whose scheme is not `javascript`, `vbscript` or `data`, or when
its `artifact_path` is absolute. A locator such
as `https://example.test/a#one#two`, one with a space, a raw non-ASCII
character or `[` outside an IPv6 literal, is not linked: the resource
embeds the normalized evidence record as base64 and keeps the locator
as an `artifact-path` prop.

## 24 · A passing record beside a failing one still meets the control

Each required evidence type needs one record whose status satisfies it.
When the same type also has a `failed` or `invalid` record, for example
a safety suite that failed in one job and passed in another, the control
is still `met` (or `partial`), and the failing record is left out of
`evidence_refs`.

The failing record is not dropped in silence: the rationale names it,
as in `Evidence promptfoo-fail (failed) of type ai_safety_eval did not
count.`

The rule is deliberate. A re-run that passes after a flaky failure is
the common case, and a rule where any failure wins would block those
releases. Changing it would change the verdict of bundles that already
exist, so it stays for the 4.x line.

To make a failure block the release, give the control one record per
input: collect only the run that gates the release, or fail the
producing job in CI before collection. Collecting only the failed run
leaves the control without satisfying evidence, and how far that
reaches depends on its criticality: a `critical` control makes the
release `not_ready`, but a `high` one, such as `AI-SAFETY-EVAL`, only
makes it `conditional`, which the default `--fail-on not_ready` lets
through with exit 0. For a `high` control, gate with
`--fail-on conditional`.

## 25 · OSV CVSS v2 vectors are not scored

The OSV parser scores CVSS 3.0, 3.1 and 4.0 vectors. A CVSS v2 vector
(`AV:N/AC:L/Au:N/...`, with no `CVSS:` prefix) is not scored: the finding
takes the advisory's own qualitative rating (`database_specific.severity`)
when it carries one, and `medium` otherwise. A purely v2-rated advisory can
therefore land in a different severity bucket than its v2 base score would
suggest. When an advisory also carries a v3 or v4 vector, the highest
scored vector wins and the v2 entry is ignored.

## 26 · Evidence from another commit lowers the verdict, it does not block it

`evaluate --evidence` accepts records collected for another release or
commit. Each mismatch is recorded in `collection_errors` (as
`evidence[<release>@<commit>]`) and a `ready` verdict becomes
`conditional`; a `conditional` or `not_ready` verdict is left as it is. With
the default `--fail-on not_ready` the run exits `0`. Carrying part of an
evidence set forward can be deliberate, so the tool reports it instead of
refusing it; pass `--fail-on conditional` when evidence must come from the
commit being released.

A file can also say itself which commit it was made for. Three formats are
compared with `--commit-sha`: SARIF (`versionControlProvenance`, which GitHub
adds to the analyses it returns), Trivy JSON (`Metadata.Commit`, on a git
repository) and SLSA provenance (the source commit among its dependencies),
also when npm, PyPI or the GitHub API returns the provenance inside a list of
attestations. A mismatch is reported by `run`, `collect` and `evaluate`, and
recorded in the `summary` and `metadata` of the evidence (`declared_commits`,
`release_commit_match: false`). It changes neither the status of the evidence
nor the verdict, and it is not a collection error, except for a Trivy report
with no findings, which gives no evidence. `--strict-inputs` refuses all of
these with exit `3`. Every other format, and a file that names no commit, is
taken as evidence for the release you state.

## 27 · Known vulnerabilities in two dependencies

`httpx` and `PyYAML` have published vulnerabilities that let an input use a lot
of memory or CPU. They can slow down or end a run. They do not change a verdict.

- `httpx`, CVE-2026-142228 and CVE-2026-142229: a server can answer with a
  compressed body that is very large once decompressed, or with many encodings.
  The CLI uses `httpx` only for `--pull-request` and `--workflow-run`, against
  the GitHub API. On 22 December 2026 no published version of `httpx` had the
  fix.
- `PyYAML` before 6.0.5, CVE-2026-142207: a base-60 number with many places,
  such as `1:1:1:1`, takes a time that grows with the square of its length. The
  CLI reads YAML from `--attestations-dir`, `--exceptions-dir` and `--catalog`,
  and up to 4.3.5 a file of 0.5 MB took 9 seconds. From 4.3.6 on the CLI refuses
  such an integer past 1000 places with any PyYAML version, and the Docker image
  and the GitHub Action have 6.0.5. Upgrading the collector with `pip` keeps an
  older PyYAML, which a scanner still reports. To replace it, run
  `pip install --upgrade "pyyaml>=6.0.5"`.

Take the files of those three options only from people who can already change the
pipeline, also when they are JSON, and set a time limit on the job.

## 28 · `evaluate` trusts the records in the evidence file

`evaluate` checks the shape of the evidence file, not who wrote it. Somebody
who can edit the file between two CI jobs can turn a `failed` record into a
`passed` one, and the bundle does not show it.

To find an edited file, carry its SHA-256 from one job to the next by another
way than the file itself, for example a job output, and compare it before
`evaluate`. `collect` prints the value, and it is `sha256` in the
`evidence_collected` event.

`evaluate --verify-artifacts` answers a different question: whether the files
that the evidence was collected from are still the same. An edited record keeps
the path and the hash of its file, so this option does not find it. `collect`
gives every record both. The records that `run` makes from `--pull-request` and
`--workflow-run` have neither, so evidence taken from such a bundle has some
that are listed and not compared. A file name that is not UTF-8 is recorded with
U+FFFD in it, so its file is reported as not there.

A job that has the artifacts can use `run`, which reads them itself and needs no
evidence file.
