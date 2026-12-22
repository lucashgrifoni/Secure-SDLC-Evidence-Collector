# Security Policy

## Reporting a vulnerability

**Do not open a public GitHub issue for security problems.**

Please email [lucas.henriquegrifoni@gmail.com](mailto:lucas.henriquegrifoni@gmail.com)
with a subject line starting with `[secure-sdlc-evidence-collector]` and
include:

- a clear description of the vulnerability,
- the affected version or commit SHA,
- a reproducer (command, input, or minimal code sample),
- any mitigation you've already applied.

We aim to acknowledge reports within **3 business days** and provide a
remediation plan within **10 business days** for confirmed
vulnerabilities.

## Supported versions

| Version line | Status |
|--------------|--------|
| `4.x` | actively supported |
| `< 4.0` | end of life; please upgrade to `4.x` |

## Disclosure policy

We practice coordinated disclosure:

1. You report the issue privately.
2. We confirm, fix, and release a patched version (and a CVE when
   applicable).
3. We credit you in the release notes unless you prefer to remain
   anonymous.
4. Public disclosure lands no earlier than 24 hours after the patched
   version is available, or 90 days after initial report — whichever
   comes first.

## Product security posture

The tool is designed with the same rules it enforces on others:

- no hardcoded secrets; tokens read from the environment only,
- 25 MB safety cap per ingested artifact, control catalog and CISA KEV feed, and
  50 MB for an EPSS feed once decompressed,
- SHA-256 integrity hash recorded for every ingested file,
- strict Pydantic schema (`extra='forbid'`) on every canonical type,
- XML parsing via `defusedxml` (no external entity resolution),
- no PR body, reviewer email, or token ever written to logs,
- deterministic bundle JSON so audit integrity hashes are stable,
- `publish-pypi.yml` signs releases keyless with cosign (Sigstore Rekor
  transparency log) and attaches SLSA Build Level 3 provenance. Every
  public release since `v2.0.0` (the first public release line) is signed
  and carries provenance, except `v3.0.0`: its pipeline failed before
  anything was signed, so it has no release assets, PyPI upload or image.
  Verify with `cosign verify-blob` against the
  `https://token.actions.githubusercontent.com` OIDC issuer and the exact
  certificate identity
  `https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/.github/workflows/publish-pypi.yml@refs/tags/v<version>`
  (commands in the [docs](https://lucashgrifoni.github.io/Secure-SDLC-Evidence-Collector/docs/#verifying-signatures)).

## Scope

In scope for vulnerability reports (the project has no paid bug bounty):

- parser injection or resource-exhaustion via malformed SARIF / SBOM /
  JUnit / attestation / exception inputs,
- the tool writing outside the `--output-dir` it was given, for example
  through a crafted name inside an input file (an `--output-dir` value
  that itself contains `..` is honoured as typed, like any CLI output
  path, and is not a vulnerability),
- evaluation rules that mark `ready` when a required critical control
  is genuinely missing,
- leakage of secrets via logs, error messages, or generated bundles,
- dependency confusion or supply-chain risk in our release pipeline.

Out of scope:

- issues in third-party SARIF / SBOM tools themselves,
- DoS that requires privileged filesystem access,
- missing security headers in the `summary.html` artifact when served
  outside the tool's default invocation.
