# Threat Model — Secure SDLC Evidence Collector

This document is the public threat model for the collector itself —
the project ships secure-SDLC tooling, so it owes its users a visible
analysis of how its **own** trust boundaries are protected.

The model was written for the v1.x line, including the REST API, plugin
and OSCAL surfaces added in v1.1.0 (§2.5). It has had point updates
since, but it has not been re-reviewed as a whole against the surface
added in 2.x through 4.x (the current line is 4.x), such as EPSS/KEV
feed enrichment, multi-VEX ingestion, the CRA operator context file and
per-file output locks. Major-version changes that alter attack surface
(REST API, plugin loading, persistent storage) should update it before
they ship.

---

## 1 · System overview

### Trust boundaries

```
┌─────────────────────────────────────────────────────────────────────┐
│  Operator's machine (CI runner or local dev)                        │
│                                                                     │
│   ┌────────────┐    ┌──────────────┐    ┌───────────────────┐       │
│   │  Artifacts │ ─▶ │  Collector   │ ─▶ │  Bundle outputs   │       │
│   │  on disk   │    │  (Python)    │    │ (JSON/MD/HTML)    │       │
│   └────────────┘    └──────┬───────┘    └───────────────────┘       │
│                            │                                        │
└────────────────────────────│────────────────────────────────────────┘
                             │ (only when --pull-request, --workflow-run,
                             │  or GitLab equivalents are used)
                             ▼
                  ┌─────────────────────┐
                  │  GitHub / GitLab    │  ← outbound HTTPS only
                  │  REST APIs          │
                  └─────────────────────┘
```

### Assets

| Asset                       | Why it matters                                                          |
|-----------------------------|-------------------------------------------------------------------------|
| **`bundle.json`**           | Authoritative release-readiness statement; consumed by signing + audit. |
| **Tokens** (`GITHUB_TOKEN`, `GITLAB_TOKEN`) | Allow read-access to private metadata; must never appear in logs. |
| **Source artifacts**        | The integrity hash stored in the bundle binds the artifact byte-for-byte; corrupting it breaks audit chain. |
| **Cosign signing identity** | Issued by Sigstore via OIDC; abuse would let an attacker sign a fake bundle. |

### Adversaries in scope

- **Malicious artifact author** — somebody with write access to the
  evidence directory can plant a crafted SARIF/SBOM/JUnit/ZAP/YAML
  file that exploits the parser.
- **Repository write attacker** — somebody who got merge rights or
  forced a malicious commit to `main` and wants the next release
  bundle to lie.
- **Network attacker on the runner** — exfiltrating tokens, MITM-ing
  GitHub or GitLab API calls.
- **Downstream relying party who got a tampered bundle** — tries to
  detect it.

Out of scope: pre-image attacks against SHA-256, compromise of the
operator's GitHub/Sigstore account, supply-chain compromise of Python
itself.

---

## 2 · STRIDE-by-component analysis

### 2.1 Local parsers (`src/evidence_collector/parsers/`)

| Threat                            | Mitigation                                                                                                                |
|-----------------------------------|---------------------------------------------------------------------------------------------------------------------------|
| **DoS via huge file** (zip-bomb-style SARIF/SBOM/JUnit) | 25 MB cap per artifact (`MAX_INPUT_BYTES` in `_common.py`); enforced before parsing.                                      |
| **DoS via decompression** (a small `.csv.gz` that expands to gigabytes) | An EPSS feed is read up to 50 MB of decompressed content and refused past it (`read_feed` in `intelligence/_feeds.py`). A CISA KEV feed and a control catalog stop at 25 MB. No other input is decompressed. |
| **XML external entity / billion laughs** | All XML parsing goes through `defusedxml.ElementTree`. The stdlib `ElementTree` is imported only for typing.              |
| **Malicious YAML deserialization** | `SafeLoader` exclusively (via `safe_load_yaml` in `_common.py`); never the full or unsafe loaders.                                                      |
| **YAML alias expansion / billion laughs** | Every YAML read (attestations, waivers, `--catalog`) goes through `safe_load_yaml`, which refuses a document whose aliases would grow it by more than `MAX_YAML_ALIAS_EXPANSION` (1,000,000 nodes plus scalar characters) and any recursive alias, as a parse error. The on-disk cap alone cannot see this: a 421-byte file expanded to a 34.6 MB bundle. |
| **Path traversal via `../` in attestation paths** | Paths in attestations are stored verbatim in metadata but never resolved or read by the collector.                        |
| **Symbolic link target outside artifacts dir** | Directory links (symlinks and Windows junctions) below a walked directory are never followed; each is recorded as a collection error instead of being skipped silently. A directory passed on the command line may itself be a link. File links are followed and ingested: `ensure_file()` neither resolves the path nor checks containment (residual risk below). |
| **The tool's own verdict supplied as evidence** | A Statement that carries this tool's bundle or its verdict, as an SVR or a VSA, is recognised by content in every envelope and never becomes evidence, and neither does its gap SARIF. Otherwise a `not_ready` release could satisfy controls of the next one. |
| **A scan of another commit supplied as evidence** | SARIF, Trivy JSON and SLSA provenance can name the commit they describe. A mismatch with `--commit-sha` is recorded in the evidence, or in `collection_errors` when the file gives none, and reported. `--strict-inputs` refuses the file. Other formats name no commit and are taken as the operator states them. |
| **An input that is silently not evidence** | Every file no parser recognises and every input that cannot be read is listed on the console and in the NDJSON log; read failures are also in the bundle. `--strict-inputs` exits 3 without a bundle instead. |
| **Pydantic validation bypass via `extra` fields** | Every domain model sets `extra="forbid"`; unknown keys are a hard error.                                                  |

Residual risk: a file that satisfies the formal schema but states
something false is accepted, for example a JUnit report that declares
more passing tests than ran. From 4.3.0 the JUnit parser corrects what
cannot be true: a negative count is read as 0, and each count is the
larger of the suite attribute and the matching `<testcase>` elements, so
a suite that omits `failures` but holds a failing test case fails. Up to
4.2.0 only the suite attributes were read, so that suite passed. Beyond
that we treat the content as the operator's responsibility; the bundle
records the artifact's SHA-256 so tampering after the fact is
detectable, and `verify --artifact-root` compares the files with it.

Residual risk: **file** links are followed by design. A symbolic link
to a file inside an artifacts directory is ingested like a regular file
wherever its target lives, including outside the artifacts directory or
on another filesystem. `ensure_file()` only expands `~`, checks that
the path is a regular file and applies the size cap; it does not
resolve the path or check containment. Directory links inside the tree
are the opposite case: they are not followed, and each one is reported
as a collection error. Keeping file links that point outside the tree
out of the artifacts directory is the operator's responsibility; the
recorded SHA-256 identifies what was actually read, because each parser
hashes the same bytes it parses.

### 2.2 Collectors (`src/evidence_collector/collectors/`)

| Threat                                | Mitigation                                                                                                                                    |
|---------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------|
| **Token leakage in logs**             | `GITHUB_TOKEN` / `GITLAB_TOKEN` are read from the environment, never echoed to stdout/stderr; `_configure_logging` does not include env vars. `httpx` quotes a header or a proxy URL that it cannot use, so a token or a proxy setting like that ends the run with an error that names the variable only. |
| **SSRF via attacker-controlled URL**  | Both collectors accept a fixed `api_base` (defaults to `https://api.github.com` / `https://gitlab.com/api/v4`) and a `repository`/`project` slug; raw URLs are never accepted from artifacts.  |
| **MITM on the API call**              | `httpx` defaults to verifying TLS chains against the system trust store; we never set `verify=False`.                                         |
| **PR body / reviewer comment exfiltration** | We extract structured fields (approvals, run state) and explicitly *do not* persist PR description or comments to the bundle.                |
| **Token-replay**                      | Tokens are short-lived OIDC-issued runner tokens or PATs; the collector does not cache, rotate, or persist them.                              |

Residual risk: an attacker with network access to the runner could
observe metadata (which repos we're reading). We accept this.

### 2.3 Scoring + control engine

| Threat                                | Mitigation                                                                                                                  |
|---------------------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| **Catalog override that disables critical controls** | `--catalog` fully replaces the default catalog by design (ADR-0005); the operator explicitly opted in. The bundle records the origin, name and digest of the catalog, and the console names a catalog that is not the default. |
| **Waiver abuse** (perpetual exception) | Exceptions have an end (`expires_at`) and expired waivers do not apply. Justifications under 10 chars are rejected at the Pydantic layer to discourage rubber-stamp text. Residual: nothing limits the window, and a waiver with no `scope` covers every application and release. The console, the events and the reports point out a waiver that has no scope or lasts more than 92 days, and the release manager decides. |
| **Evidence file edited between `collect` and `evaluate`** | `evaluate` trusts the records in the file. `collect` prints the SHA-256 of the file, for the next job to compare. `evaluate --verify-artifacts` compares the artifacts with the hashes in the records. A recorded path that leaves `--artifact-root` is reported and not opened; a link below it is followed, as `collect` does (residual risk in 2.1). An edited record is not detected (limitations §27). |
| **Score manipulation via duplicate evidence** | Evidence is normalized and deduplicated by SHA-256; duplicate paths producing the same hash count once.                     |

### 2.4 Outputs and signing

| Threat                                | Mitigation                                                                                                                  |
|---------------------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| **Bundle drift / nondeterminism**     | Structural-determinism CI gate (ADR-0002) re-runs the pipeline and compares SHA-256 after stripping volatile fields.        |
| **Bundle tampering after sign**       | `cosign sign-blob` keyless, with the signature recorded on the Sigstore Rekor public transparency log.                      |
| **Wheel/sdist tampering**             | Same cosign keyless flow; SLSA Build Level 3 in-toto provenance produced by `slsa-github-generator`.                        |
| **Container image tampering**         | Image is signed with `cosign sign` keyless; SBOM is attached as a `cosign attest` predicate (CycloneDX type).               |
| **Schema drift between collector and consumer** | `sdlc-evidence schema` exports the Pydantic-derived JSON Schema; CI re-validates the sample bundle against it on every run. |
| **Escape sequences and CI commands in evidence text** | A waiver, a scanner report or a file name can hold a terminal escape sequence, or text such as `::error::` or `##vso[...]` that a CI runner executes. The console, the log lines and the JSON events spell out control characters and the first character of such a command (`cli/_text.py`). `bundle.json` keeps the original text. |
| **Secret in a report that `pack` copies** | `pack` leaves out the report of a secret scan that is not clean, a report where a rule about secrets found something, a JUnit report where a case about secrets failed, a report with results from an unknown scanner, an attestation of a type it does not know, which can have any of them inside, and a file that the collector could not read in full. `--include` packs one of them, and `pack.json` records it. The other files are packed as they were collected, and the command says how many. Residual risk: `pack` knows a rule about secrets by a list of words, Trivy JSON of an image has the `ENV` values of the image (`Metadata.ImageConfig`), a build provenance can have build arguments and a log of the build, and an IaC report can quote a whole resource block under a rule about something else. `docs/limitations.md` §10c has the cases. |

### 2.5 Tier 4 surfaces — FastAPI, plugins, OSCAL

These three surfaces shipped in v1.1.0 and add attack surface beyond
the original CLI / parser / collector loop. They are listed
separately because they are **opt-in** and most operators will not
turn them on.

| Surface | Threat | Mitigation |
|---|---|---|
| **FastAPI GET-only API** (`src/evidence_collector/api/app.py`, behind `[api]` extra) | Unauthenticated HTTP server exposing schema/catalog/plugins/version/healthz. Run on a public network, an attacker can fingerprint the deployment and read the active control catalog. | Endpoints only answer **GET** — no `POST/PUT/DELETE`, no bundle ingestion, no token in the response. The `[api]` extra is opt-in, the binding host is the operator's choice (uvicorn binds `127.0.0.1` unless told otherwise), `/docs` and `/openapi.json` are off unless `SDLC_EVIDENCE_API_DOCS=1` is set, and `docs/limitations.md` §18 tells operators to keep the server on `127.0.0.1` or behind an authenticating proxy. No auth is enforced because the operator who runs the API is also the one who has read access to the bundle inputs; adding token auth without a real multi-tenant requirement would be theatre. |
| **Plugin entry-point system** (`evidence_collector.parsers` and `evidence_collector.collectors` groups, discovered by `evidence_collector.plugins`) | Any package installed in the same Python environment can register itself as a parser or collector and be discovered by `sdlc-evidence plugins`. A typo-squatted PyPI package could pose as a legitimate parser. | Discovery is **list-only** today — `sdlc-evidence plugins` enumerates registered entry points and `docs/plugins.md` documents the contract, but auto-wiring into `LocalArtifactCollector` is **explicitly deferred**. Until auto-wiring lands, third-party plugins must be invoked by the operator deliberately, so a typo-squat does not get loaded just by being installed. When auto-wiring lands, the bundle must record `provider` (entry-point name + version) per evidence so a downstream auditor can see which plugin produced what. |
| **OSCAL exporter** (`sdlc-evidence oscal`) | Outputs an OSCAL 1.1.x Catalog of the active control catalog. A malicious catalog override + OSCAL export could publish a misleading catalog to a downstream OSCAL consumer. | OSCAL output is read-only. The document has the name and the SHA-256 of the catalog file, the same values that the bundle records, so the two can be compared. The same `--catalog` substitution risk applies as in §2.3 row 1. |

Residual risk: an operator who runs the FastAPI surface bound to `0.0.0.0` on a runner with a public IP exposes the catalog and schema. We surface this in the docs but do not refuse to bind there — that decision belongs to the operator.

### 2.6 Supply chain of the collector itself

| Threat                                | Mitigation                                                                                                                  |
|---------------------------------------|-----------------------------------------------------------------------------------------------------------------------------|
| **Compromised third-party action**    | Third-party actions in workflows are pinned by full SHA with the semantic tag in a trailing comment, with two documented structural exceptions: `slsa-framework/slsa-github-generator/.../v2.0.0` (the SLSA generator's reusable-workflow contract requires tag-pin) and `pypa/gh-action-pypi-publish@release/v1` (the PyPA Trusted Publisher pattern). The full inventory and rationale are in `docs/program/actions-pinning-inventory.md`. Dependabot opens PRs to refresh SHAs (Actions ecosystem; major bumps land only after human review and a local validation note in `docs/program/dependabot-triage.md`). |
| **Compromised Python dependency**     | `Dependabot` covers `pip`, `github-actions` and `docker` ecosystems weekly. `security-ci-cd.yml` runs a Trivy dependency scan and Snyk Open Source (needs `SNYK_TOKEN`; skipped on Dependabot PRs) on pushes to the main branches and on pull requests, plus GitHub Dependency Review on pull requests. |
| **PyPI package squatting / build hijack** | PyPI publish uses OIDC Trusted Publisher (no long-lived `PYPI_API_TOKEN`); only the `publish-pypi.yml` workflow can publish.    |
| **Container base image vulnerabilities** | Base image is `python:3.12-slim-bookworm`; `security-ci-cd.yml` runs Trivy filesystem scans (dependencies, misconfiguration including the `Dockerfile`, secrets) but no CI job scans the built image; the image SBOM attestation lets consumers scan it. |

---

## 3 · Acknowledged residual risks

1. **No multi-tenant isolation.** The collector is a CLI/Action;
   anyone running it has full access to the artifacts they pass in.
   We do not protect against the operator themselves.
2. **No rate limiting on collectors.** A pathological run pulling
   thousands of PRs would exhaust the runner's GitHub API quota; we
   surface the failure but do not throttle proactively.
3. **No anti-replay on signed bundles.** A consumer who got a valid
   bundle could re-present it as if it were freshly produced. A relying
   party that needs freshness must read the date from the signed
   statement (`generated_at` in the default predicate, `timeCreated` in
   the SVR one, `timeVerified` in the VSA). The date in `bundle.json` is outside the structural
   digest, so a match with `verify --expected` does not cover it. We do
   not enforce freshness inside the collector.
4. **Catalog substitution attack.** An attacker with write access to
   the repo can change the override YAML to weaken controls. The
   bundle records the origin, name and digest of the catalog, so it can
   be detected afterwards, but nothing prevents it beforehand (signed
   catalogs, for example).

These are tracked in [`docs/MATURITY_ROADMAP.md`](./docs/MATURITY_ROADMAP.md)
under the appropriate tier and revisited at each major version.

---

## 4 · Reporting

Coordinated-disclosure process is documented in [`SECURITY.md`](./SECURITY.md).
Threat-model concerns that are not yet a confirmed vulnerability can
also be filed there, marked as "design feedback".
