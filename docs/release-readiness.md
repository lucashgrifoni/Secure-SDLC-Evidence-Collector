# Release readiness checklist

Go/no-go criteria the maintainer works through before merging the
release-please pull request of the Secure SDLC Evidence Collector. Gates
marked **maintainer-local** need material that is not in this repository
(the private lab corpus, a release approval); a reader cannot reproduce
them from a clone.

Public repository readiness is handled through the maintainer issue queue
and release approvals, not through committed private runbooks.

Current published line: `4.x` (the live version is shown by the PyPI
badge in the README). Last recorded pass: **4.2.0, 2026-10-16**. On the
release commit `3108f61`, GitHub CI/CD (run `38938135052`), Security CI/CD
(run `38938135161`), CodeQL (run `38938134989`) and Publish to PyPI (run
`38938185369`, on the `v4.2.0` tag) all succeeded. Those CI runs cover the
test suite and coverage gate, the sample release returning `ready` with a
stable structural digest across runs and operating systems, and the
release signing. The sample release without `--attestations-dir` returns
`not_ready` with the four expected missing critical controls
(`ORG-CODE-REVIEW`, `ORG-RELEASE-APPROVAL`, `ORG-REL-ROLLBACK`,
`SSDF-PS.2`) and exit code 2 (re-run 2026-11-09, see
[traceability §4](traceability.md)). Lint and type gates (`ruff`, `mypy --strict`) run in
`github-ci-cd.yml` and `publish-pypi.yml`; secret, SAST, SCA, IaC and
workflow gates (Semgrep, Snyk Code, Snyk Open Source, Trivy dependency /
misconfiguration / secret scans, Gitleaks, Dependency Review, `actionlint`)
run in `security-ci-cd.yml`, with native CodeQL in `codeql.yml`.
Per-release evidence packs are generated locally
and are not committed to the public repository.

---

## Quality gates

- [ ] `ruff check src tests scripts` → clean.
- [ ] `ruff format --check src tests scripts` → clean.
- [ ] `mypy --strict src tests` → zero errors.
- [ ] `pytest` → all tests pass and the coverage gate in `pyproject.toml`
      is met.
- [ ] `sdlc-evidence` console script installs from a clean venv
      (`python -m pip install -e ".[dev]"`) on Linux **and** Windows.
- [ ] Docker image builds from `Dockerfile` and runs the sample bundle as a
      non-root user.
- [ ] `Dockerfile` pins the current digest of its base image, and a scan of the
      built image has no HIGH or CRITICAL finding that a package update fixes.

## Dogfood gates

- [ ] Sample release (`examples/sample_release/`) produces `release_status =
      ready`, coverage **100**, 13/13 controls met.
- [ ] **Maintainer-local.** Self-release (`examples/self_release/`)
      produces `release_status = ready` (or `conditional` with documented
      recommended-only gaps) once the uncommitted release approval
      attestation and the generated scanner outputs are in place. A fresh
      checkout reports `not_ready`; see `examples/self_release/README.md`.
- [ ] Sample release without `--attestations-dir` produces
      `release_status = not_ready` with the expected missing critical
      controls listed in `docs/traceability.md §4`.
- [ ] `sdlc-evidence compare before.json after.json` reports zero deltas
      for two back-to-back runs on the same inputs.

## External-lab evidence (maintainer-local)

The lab corpus is not public, so these gates run only on a maintainer
machine; see [`examples/labs/README.md`](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/blob/main/examples/labs/README.md).

- [ ] Every lab in `examples/labs/` regenerates its ignored `artifacts/`,
      `logs/`, and `output/bundle.json`. `scripts/scan_all_labs.sh`
      exits `0` even when a lab is skipped or the collector fails, so
      check its output for `[skip]` and `collector exited non-zero` lines.
- [ ] Each lab's obtained verdict matches the expected verdict in
      `docs/traceability.md §4`.
- [ ] Any drift (expected ≠ obtained) is triaged — either code change,
      catalog change, or documented limitation in `docs/limitations.md`.

## Documentation gates

- [ ] `README.md` claims match implementation (no dead badges, correct
      workflow filenames, correct control count, correct example commands).
- [ ] `CHANGELOG.md` up to date with the tag being released.
- [ ] The `uses:` and `collector-version` examples in
      `.github/workflows/reusable-evidence-collection.yml` name the version
      being released. release-please cannot update them: its App token has
      no `workflows` permission, so bump that file by hand in a small PR
      merged just before the release PR.
- [ ] `docs/bundle_schema.md` matches the current Pydantic schema
      (checked by hand against `sdlc-evidence schema`; the automated
      diff in `tests/unit/test_schema_contract.py` covers only the
      committed `docs/evidence-bundle.schema.json`).
- [ ] `docs/traceability.md` reflects the current scenarios and verdicts.
- [ ] `docs/limitations.md` lists every known FP/FN and scope exclusion.

## Security gates

- [ ] `security-ci-cd.yml` (Semgrep, Snyk Code, Snyk Open Source, Trivy,
      Gitleaks, Dependency Review, actionlint) passes on the release
      commit.
- [ ] No hardcoded secrets (`gitleaks` clean, `trivy secret` clean).
- [ ] No local home-directory paths in any tracked file outside fixtures
      explicitly marked as scrubbed.
- [ ] All GitHub workflows use `persist-credentials: false`, least
      privilege `permissions:` blocks, and SHA-pinned third-party
      actions (or explicit tag pins where SHA is not available).
- [ ] Dependabot is green or every open alert has a waiver.

## Release integrity gates

- [ ] `publish-pypi.yml` signs wheel + sdist + `bundle.json` keyless with
      cosign.
- [ ] `sigstore` transparency-log entries are reachable for the latest
      release (verified with `cosign verify-blob --certificate-identity
      ... --certificate-oidc-issuer https://token.actions.githubusercontent.com`).
- [ ] `checksums.txt` (SHA-256 of wheel, sdist, `bundle.json` and SBOMs)
      published alongside release assets.
- [ ] A rehearsal of `publish-pypi.yml` is green on the release-please PR
      branch, dispatched right before that PR is merged (commands below).
      A dispatch on a branch takes the tag from the version in
      `pyproject.toml`, runs the quality gates, the reproducible build, the
      SLSA provenance, the SBOM and the release bundle, signs into the
      runner, checks that every file the release would attach exists, and
      builds the image with `push: false`. It creates no tag, release asset,
      PyPI version, GHCR tag or GitHub attestation. A pull request that
      changes the publish workflow needs its own green rehearsal on its
      branch before merge.
- [ ] A dispatch on a tag is only used to finish a release whose run
      attached nothing: the workflow refuses it once that release has
      assets, because a re-run would re-sign and replace them.

## Governance gates

- [ ] `SECURITY.md` reporting address is active.
- [ ] Issue / PR templates render correctly on GitHub.
- [ ] `CODEOWNERS` resolves to an active reviewer.
- [ ] `CONTRIBUTING.md` describes the local quality gates (`ruff`,
      `mypy`, `pytest`) and the test expectations for a change. The project
      does not require DCO sign-off.
- [ ] `CODE_OF_CONDUCT.md` reference is current.

## Go / no-go

The maintainer signs off the release only when all boxes above are
checked. A failure in any single box blocks the release until the root
cause is either fixed or documented as an accepted limitation in
`docs/limitations.md` with explicit rationale.

---

## How to run this checklist

```bash
# Quality gates
make lint typecheck test

# Dogfood gates
make run-example
# two back-to-back runs on the same inputs, then compare them
for n in 1 2; do
  python -m evidence_collector.cli.main run \
    --application payments-api --repository acme/payments-api \
    --release-id 2026.04.10 --commit-sha abcdef1234567890 \
    --artifacts-dir examples/sample_release/artifacts \
    --attestations-dir examples/sample_release/attestations \
    --output-dir "output/ready-check-$n"
done
python -m evidence_collector.cli.main compare \
  output/ready-check-1/bundle.json \
  output/ready-check-2/bundle.json

# not_ready case: the same inputs without --attestations-dir (exits 2)
python -m evidence_collector.cli.main run \
  --application payments-api --repository acme/payments-api \
  --release-id 2026.04.10 --commit-sha abcdef1234567890 \
  --artifacts-dir examples/sample_release/artifacts \
  --output-dir output/not-ready-check

# External-lab evidence (maintainer-local, needs the lab corpus)
LAB_ROOT=/path/to/the/lab/corpus bash scripts/scan_all_labs.sh

# Publish rehearsal (on the release-please PR branch, before merging it)
branch="$(gh pr view <release-pr-number> --json headRefName --jq .headRefName)"
gh workflow run publish-pypi.yml --ref "$branch"
gh run watch "$(gh run list --workflow publish-pypi.yml --branch "$branch" \
  --limit 1 --json databaseId --jq '.[0].databaseId')" --exit-status

# Security gates (locally, before tagging)
gitleaks detect --source . --redact
trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL .
semgrep scan --config p/security-audit --config p/secrets --error

# Reproducibility (clean container)
docker build -t sdlc-evidence:check . && \
  docker run --rm -v "$PWD/examples/sample_release:/data:ro" \
    sdlc-evidence:check run \
      --application payments-api --repository acme/payments-api \
      --release-id 2026.04.10 --commit-sha abcdef1234567890 \
      --artifacts-dir /data/artifacts --attestations-dir /data/attestations \
      --artifact-root /data \
      --output-dir /tmp/bundle

# Base image: the digest to pin, then a scan of the image built above
docker buildx imagetools inspect python:3.12-slim-bookworm --format '{{.Manifest.Digest}}'
trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 sdlc-evidence:check
```
