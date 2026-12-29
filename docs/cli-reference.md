# CLI reference

Every command, option group, exit code and verdict rule of `sdlc-evidence`.
For a guided first run, start with [Getting started](getting-started.md).

## Commands

```
sdlc-evidence run                    # full pipeline: collect + evaluate + export
sdlc-evidence collect                # walk directories, write evidence and collection errors as JSON
sdlc-evidence evaluate               # evaluate the evidence files that collect wrote, export bundle
sdlc-evidence bundle                 # partial alias of evaluate (no waivers, risk mode or --fail-on)
sdlc-evidence controls               # print the active control catalog
sdlc-evidence compare BEFORE AFTER   # diff two bundles (coverage, status, per-control)
sdlc-evidence oscal [--output PATH]  # render the control catalog as OSCAL Catalog JSON
sdlc-evidence oscal --kind assessment-results --bundle BUNDLE  # OSCAL Assessment Results (limits: limitations.md §22-23)
sdlc-evidence plugins                # list parser and collector entry-point plugins
sdlc-evidence schema [--output PATH] # emit JSON Schema for EvidenceBundle
sdlc-evidence doctor [--json]        # run local environment health checks
sdlc-evidence verify BUNDLE_PATH     # print a bundle's structural SHA-256; with --expected, compare it
sdlc-evidence verify BUNDLE_PATH --reports  # also check the report.md and summary.html next to it
sdlc-evidence verify BUNDLE_PATH --consistency  # also check that the verdict follows from the evaluations
sdlc-evidence verify BUNDLE_PATH --artifact-root DIR  # also check the files the evidence was collected from
sdlc-evidence pack BUNDLE_PATH [-o PATH]   # one tar with a bundle, its reports and the files its evidence came from
sdlc-evidence enrich BUNDLE_PATH     # attach EPSS + CISA KEV intelligence; re-applies a recorded --risk-mode
sdlc-evidence vex BUNDLE_PATH        # emit an OpenVEX document from a bundle
sdlc-evidence statement BUNDLE_PATH  # wrap a bundle as an in-toto Statement v1
sdlc-evidence guac BUNDLE_PATH [-o PATH]   # emit a GUAC-collector container from a bundle
sdlc-evidence sarif BUNDLE_PATH [-o PATH]  # write unmet controls as SARIF 2.1.0 for code scanning
sdlc-evidence exceptions validate PATHS... [--catalog FILE]  # validate waiver files; with --catalog, also their control ids
sdlc-evidence exceptions list DIRECTORY    # list every valid waiver in a directory
sdlc-evidence --version
```

OpenVEX requires an individual or an organization as the author of a document.
Name yours in `vex`:

```bash
sdlc-evidence vex output/bundle.json --author "Acme PSIRT <psirt@acme.example>"
```

The author is a name, an email address or a URI, on one line and with at most 200
characters. A value with no letter or digit is refused with exit `3`, and so is one
with a control or format character, such as a byte order mark. The author answers for every statement in the
document, those from `--consume` too. Without the option the author is the
collector, and the command says so on stderr and exits `0`. The collector does not
check who the author is and does not sign the document. Sign the file with the
identity that the author names.

To merge a supplier's VEX into `vex` output, pass the file and the identifier of
your release; a consumed statement that names no product of this release is
skipped with a warning (see [limitations §16](limitations.md)):

```bash
sdlc-evidence vex output/bundle.json --consume supplier.vex.json \
  --product pkg:pypi/your-package@1.2.3
```

`--risk-mode epss-weighted` (on `run` and `evaluate`) only weighs EPSS / CISA
KEV data that is already on the evidence, and collection never attaches any.
The working flow is `run --risk-mode epss-weighted`, then
`enrich bundle.json --epss-feed ... --kev-feed ...`: `enrich` re-derives
`release_status` under the mode recorded in the bundle (a bundle built with the
default `off` keeps its verdict). `enrich` exits `0` either way, so gate on the
enriched bundle's `summary.release_status`, or pass its evidence to
`evaluate --risk-mode epss-weighted`. `enrich` also names the CVEs that the EPSS
feed has no score for. Details in [limitations §14](limitations.md).

## Release context (required on `run`)

- `--application` · `--repository` · `--release-id` · `--commit-sha`
- optional: `--branch`, `--environment`, `--owner-team`, `--pipeline-run-id`,
  `--build-id`, `--artifact-digest`, `--tag`

`--commit-sha` takes 7 to 64 hexadecimal characters and not a name such as
`HEAD`. Use `--commit-sha "$(git rev-parse HEAD)"` for the commit you are on.

`--environment` defaults to `production` and is recorded in the bundle as
stated fact. Set it explicitly when the run is not a production release, so the
evidence does not claim an environment nobody asserted.

### Ingestion options

- `--artifacts-dir PATH` — folder with SARIF, SBOM, JUnit files
  (repeatable). Directory links (symlinks, junctions) inside it are not
  followed; each one is reported as a collection error.
- `--attestations-dir PATH` — folder with YAML/JSON attestations
  (repeatable).
- `--catalog FILE.yaml` — override the default control catalog: a path, or
  the name of a bundled catalog with or without `.yaml` (`catalog-ssdf-1.2`
  and `catalog-ssdf-1.2.yaml` both work). A file with that name in the working
  directory is used instead, with a warning; write `./catalog-ssdf-1.2.yaml`
  when you mean the file. With `catalog.yaml` your own file is expected, so the
  warning comes when the bundled one is used. The summary names every catalog
  other than the default.
- `--artifact-root PATH` — base directory that absolute artifact paths
  are rewritten against, so the bundle records repo-relative paths
  instead of leaking local filesystem locations. Recommended in CI. Without
  it, an absolute input directory is recorded in full and the command warns.
- `--exceptions-dir PATH` — folder with YAML/JSON waiver files
  (repeatable). The output ends with the waivers to check: one that waived a
  control although it has no `scope` or lasts more than 92 days, and one that
  names a control the catalog does not have. They do not change the verdict.
- `--fail-on ready|conditional|not_ready` — severity at which the exit
  status turns non-zero. Default `not_ready`; `ready` is accepted and behaves
  like `conditional`. See [Exit codes](#exit-codes).
- `--strict-inputs` — exit `3` and write nothing when an input is not evidence
  for this release: a file no parser recognises, a file or directory that
  cannot be read, or a file made for another commit. On `run`, `collect` and
  `evaluate`. `evaluate` also stops on what `collect` wrote down about its own
  inputs, so in the split flow the flag on `evaluate` covers both.

### GitHub integration (opt-in)

```bash
export GITHUB_TOKEN=ghp_...
sdlc-evidence run \
  --application payments-api \
  --repository acme/payments-api \
  --release-id 2026.04.10 \
  --commit-sha abcdef1234567890 \
  --pull-request 184 \
  --workflow-run 1001 \
  --artifacts-dir artifacts \
  --output-dir output
```

`--pull-request auto` reads the pull request that was merged as `--commit-sha`, so a
release made from a tag needs no number. The commit has to be the merge commit of the pull
request or its last commit. One that has it further back does not count, because the approval
is for the last commit. When there is no such pull request, or more than one, no code review
is recorded and a warning says so.

A review needs `GITHUB_TOKEN`, also in a public repository. Without it GitHub does not
say who can write to the repository, and a review with an approval is `unknown`, which
meets no control.

The GitHub collector never logs tokens and reads them from environment only.

`--workflow-run` evidence passes only when that run concluded with
`success`. A run that is queued, in progress, skipped, neutral, waiting on
an approval (`action_required`) or `stale` is recorded as `unknown` and
satisfies no control. The run executing the collector is still in progress
when it is read, so passing its own id (for example `${{ github.run_id }}`
from the same job) cannot satisfy a control such as OSPS-QA-03.01. Pass the
id of a run that has already finished.

## Exit codes

`run`, `evaluate` and `bundle` turn the release status into an exit code, which
is what makes the CLI a drop-in gate in a pipeline. `--fail-on` sets how severe
the status must be before the exit is non-zero — it **raises** the bar, it never
lowers it. The full matrix:

| `release_status` ↓ / `--fail-on` → | `ready` | `conditional` | `not_ready` *(default)* |
|---|---|---|---|
| `ready`       | 0 | 0 | 0 |
| `conditional` | 1 | 1 | **0** |
| `not_ready`   | 2 | 2 | 2 |

Read the bold cell before wiring a gate: **with the default `--fail-on=not_ready`,
a `conditional` release exits `0`.** Pass `--fail-on conditional` if a conditional
verdict must stop the pipeline.

The CI surfaces set their own threshold, and they do not all match the CLI
default:

- GitHub Action (`action.yml`): `fail-on` defaults to `not_ready`, so a
  `conditional` release passes the step.
- Reusable workflow (`reusable-evidence-collection.yml`): gates at `not_ready`
  by default, like the Action.
- GitLab CI/CD Catalog component (`examples/gitlab-component`): `fail-on`
  defaults to `conditional`, so a `conditional` release fails the job.
- Legacy GitLab template (`examples/gitlab-ci`, deprecated in favour of the
  component): `FAIL_ON` defaults to `not_ready`.

`bundle` is a partial alias of `evaluate`: it always runs with `--fail-on
not_ready` and does not accept `--owner-team`, `--exceptions-dir`,
`--artifact-root`, `--risk-mode`, `--epss-percentile-threshold`,
`--strict-inputs` or `--verify-artifacts`, so waivers and the risk-weighted
verdict cannot be applied through it. Passing any of those options exits `3`.
Use `evaluate` when you need any of them.

`--evidence` of `evaluate` and `bundle` can be given multiple times, with the
file that `collect` wrote in each CI job:

```bash
sdlc-evidence evaluate --evidence scans.json --evidence attestations.json \
  --application payments-api --repository acme/payments-api \
  --release-id 1.0.0 --commit-sha "$(git rev-parse HEAD)" --output-dir output
```

The bundle has the records in the order of the files, so keep that order to get
the same digest. A record that is in two files is kept once, and so is a
collection error. Two different records with one evidence id exit `3`, because
the bundle could not say which one it means.

A record has the path of its file and not the job that it came from. When two jobs
collect a file with the same path, such as `reports/junit.xml`, `pack` and
`--artifact-root` report a mismatch, because they find one file where the evidence
has two. Give each one a path of its own before `collect`, such as
`reports/py312/junit.xml`.

Every other command reports a verdict but never encodes it in the exit status —
`compare`, `controls`, `plugins`, `schema`, `oscal` and `doctor` exit `0` on
success regardless of the release status, and `compare` in particular does
**not** fail a build on regression.

`doctor` is the one exception to the taxonomy below: it exits `0` when every
required check passes and `1` when any required check fails (optional checks,
such as a missing token or `cosign`, never fail). That `1` is not a
`conditional` verdict. It is kept for compatibility in the 4.x line and will
move to `3` in the next major release, in line with every other failure.
`doctor` also runs on a broken install: if a required dependency such as
`defusedxml` is missing, its `Import:` row fails and it exits `1`, while every
other command prints one line naming the missing package and exits `3`.

**Every failure that is not a release verdict exits `3`.** A missing or
malformed bundle, an unreadable catalog, an invalid `--commit-sha`, an
`--epss-feed` that could not be read, a rejected `--predicate-type` — all of
them, on every command, with a single-line explanation (`sdlc-evidence
--verbose <command>` for the traceback). The full taxonomy:

| Code | Meaning | Where |
|---|---|---|
| `0` | `ready`, or a command that does not gate | everywhere |
| `1` | `conditional`; for `doctor`, a failed required check (see above) | `run`, `evaluate`, `bundle` (subject to `--fail-on`), `doctor` |
| `2` | `not_ready`; for `verify`, a digest, a report or an artifact that does not match, or a bundle that contradicts itself; for `pack`, a file or a report that does not match | `run`, `evaluate`, `bundle`, `pack`, and `verify` with `--expected`, `--reports`, `--consistency` or `--artifact-root` |
| `3` | the command could not run: bad input, unreadable file, failed validation | every command |

A wrapper can therefore branch on the code alone. Outside `doctor`, `1` means
`conditional` and nothing else; `3` means "nothing was produced, do not read
this as a verdict".

An output that would replace a file the command read exits `3` too, and the
file stays as it was. That covers the bundle given to `vex`, `sarif`,
`statement`, `guac` and `oscal`, the catalog given to `oscal`, every file that
`pack` reads, and every file
in an input directory that gave `run`, `collect` or `evaluate` evidence or a
waiver. `enrich` writes its bundle in place, and `evaluate` can write over the
`--evidence` file, because the bundle carries the same evidence. An earlier
output of this tool in an input directory is not evidence, so it can be written
again.

One input is deliberately not fatal: an input directory passed to `run`,
`collect` or `evaluate` (`--artifacts-dir`, `--attestations-dir`,
`--exceptions-dir`) that does not exist, or is a file. The command records it
in the bundle's `collection_errors`, prints it under "Collection warnings" (a
`collection_error` event with `--json-logs`), writes the bundle, and exits with
the verdict for whatever evidence it did find. That is usually `2`
(`not_ready`) when the missing directory held the evidence, but a missing
`--exceptions-dir` next to complete evidence can still exit `0`. The GitHub
Action passes a configured `exceptions-dir` through even when it is missing,
and the reusable workflow and the
[GitLab CI/CD Catalog component](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/blob/main/examples/gitlab-component/README.md) always
pass `--artifacts-dir`; all three expect a bundle back. To stop a pipeline
on a missing directory, pass `--strict-inputs`: the command then exits `3` and
writes no bundle.

The exception is `run` with nothing readable at all: when no input directory
is passed, or none of the directories passed exists, and no `--pull-request`
or `--workflow-run` is requested, there is no evidence to evaluate, so it
exits `3` and writes no bundle. The wrappers hit this case too. The GitHub
Action skips an `artifacts-dir` or `attestations-dir` that does not exist, so
when both are missing and no pull request or workflow run is set, the step
exits `3` with no bundle and empty outputs, unless the configured
`exceptions-dir` exists. `collect` is more lenient in the same cases: it warns,
writes an evidence file with no evidence and exits `0`. With `--strict-inputs`
it exits `3` too, and writes nothing.

> Before `3.0.0` this was inconsistent: `vex`, `guac`, `statement`, `enrich`
> and `oscal` returned `2` for a malformed input — the same code as a
> `not_ready` release — while `verify`, `compare` and `evaluate` returned `3`.
> See [the 3.0.0 upgrade notes](upgrading.md#300).

Usage errors exit `3` as well: an unknown flag, a missing required option, or a
rejected value such as `--fail-on banana`. The CLI replaces Click's default of
`2` for them, because `2` is the `not_ready` verdict.

## JSON logs (`--json-logs`)

`--json-logs`, or `SDLC_JSON_LOGS=1` in the environment, turns stdout into
NDJSON: one JSON object per line, each with an `event` field, failures and
usage errors included. The option goes before the command, as in
`sdlc-evidence --json-logs run ...`, and so does `--verbose`. `--version` prints a `version` event; `--help` stays
plain text, and so does the help printed by `sdlc-evidence` or
`sdlc-evidence exceptions` run without a subcommand, which exit `0`. Without
JSON logs, human-readable errors go to stderr. Text that comes from an input is
shown with its control characters spelled out (`\x1b`), and so is the first
character of what a CI runner would execute (`\x3a:error::`).

Commands whose output is a document wrap it in an event under JSON logs:
`schema` prints `schema_emitted` with the schema under `.schema`, and `oscal`
prints `oscal_emitted` with the document under `.document`. Use `--output` to
write the bare document to a file, or leave JSON logs off for that step.
`compare --format json` and `doctor --json` print the raw document only when
JSON logs are off. Every event, the command that emits it and its payload
keys are listed in the [JSON logs event reference](json-logs.md); the
gate result of `run`, `evaluate` and `bundle` is the `bundle_built` event.

## Release status rules

| Rule | Verdict |
|------|---------|
| Every control is met, waived or not applicable: no required or recommended evidence is missing | `ready` |
| A high control lacks required evidence | `conditional` |
| Only recommended evidence is missing, or medium-criticality controls lack evidence | `conditional` |
| A critical control lacks required evidence | `not_ready` |

The "missing critical/high evidence" line in the report and the console lists
the gaps from both critical and high controls; only the critical ones make the
release `not_ready`.

In the default catalog the five critical controls are SBOM, code review,
release approval, rollback plan and artifact signature. The SAST, SCA, secrets
and test controls are high, so a release that meets the critical controls but
has no scanner or test evidence at all is `conditional`, and under the default
`--fail-on not_ready` it exits `0`.
The bundled `catalog-fedramp-cr26` has no critical control, so it can return
`conditional` but never `not_ready`. Pass `--fail-on conditional` when those
gaps must stop the pipeline.

Evidence anchored to another release or commit (an `evaluate --evidence` file
collected for an older build, for example) is recorded in `collection_errors`
and lowers a `ready` verdict to `conditional`; it is not refused. Under the
default `--fail-on not_ready` that run still exits `0`, so a pipeline that
reuses evidence across commits should pass `--fail-on conditional`.

`evaluate --verify-artifacts` compares each artifact with the SHA-256 that the
evidence has for it, and a file that is missing or changed has the same effect:
a collection error, and `conditional` instead of `ready`. Paths start at
`--artifact-root`, or at the current directory; one that leaves it, such as
`../report.json`, is reported too, and never opened. Links are followed, as
`collect` follows them. Pass the option with `--fail-on conditional` or
`--strict-inputs` to stop the job. It does not find a record that was edited in the evidence file; for that,
compare the SHA-256 that `collect` prints ([limitations §28](limitations.md)).

`verify` with no other option compares nothing. It prints the digest of the bundle
as it is, exits `0`, and says so on stderr. A job that checks a bundle needs
`--expected` with a digest that did not travel with the bundle, or a signature.
The digest leaves out `bundle_id`, `generated_at`, `collected_at` and
`evaluated_at` ([limitations §8](limitations.md)).

`verify --artifact-root DIR` compares the files that the evidence was collected
from, below `DIR`, with the SHA-256 that the bundle has for each. A changed file
exits `2`. A file that is missing, unreadable or outside `DIR` exits `3`, and so
does a bundle with no file to compare. Records that name no file are listed.

`verify --reports` renders `report.md` and `summary.html` again from the bundle
and compares them with the ones in its folder, line endings aside. Each one is a
`match`, a `mismatch` (exit `2`) or `not compared` (exit `3`). The last one is for
a report that another version of the collector wrote in another way, or that
names no version, as the ones before 4.4.0 do. What it proves is that the reports
belong to that bundle. For the bundle itself, compare its digest with one you
got some other way (`--expected`), or check its signature. When you hand the
reports to people who do not have the collector, sign the three files together.

`verify --consistency` evaluates each control again with the evidence and waivers
in the bundle, and derives the gaps, the counts, the confidence score and the
verdict from that. It names each part that differs and exits `2`. A bundle whose
verdict was edited to `ready` on its own is found this way, with no digest to
compare. One where every part was edited to agree is not: that takes `--expected`
or a signature. The control catalog is not read, so the coverage score and the
types of evidence that each control asks for are taken as the bundle has them.

`statement --predicate-type` takes `evidence-bundle`, the default, for the whole
bundle, `svr` for the verdict, or `vsa` for the verdict about the artifact of the
release ([SLSA verification summary](#slsa-verification-summary)). `witness` and
`slsa-provenance` are deprecated and give a warning, because the bundle is neither
a Witness attestation nor SLSA provenance
([ADR-0007](adr/0007-intoto-predicate-type-variants.md)).

Release status is **derived from the criticality of gaps**, never from the
numeric score, so a cosmetic "high score" cannot override a missing
critical control. Scores exist only to signal coverage direction over time.

## Control catalog

The default catalog ships with **13 controls** covering SAST, SCA, secrets
scanning, SBOM, tests, code review, threat model, release approval, rollback
plan, artifact signing, and three OWASP SAMM practices (Threat Assessment,
Secure Build, Security Testing). They are mapped to NIST SSDF practices when
applicable (PS.2/PS.3/PW.1/PW.4/PW.7/PW.8), to OWASP SAMM practice IDs
(DESIGN-TA-1, IMPL-SB-2, VERIF-ST-1), and to org-internal IDs for everything
else.

Inspect it with `sdlc-evidence controls`, or replace it with your own via
`--catalog path/to/your_catalog.yaml`. Schema:

```yaml
controls:
  - control_id: "MY-ORG-1"
    framework: "ORG_INTERNAL"
    name: "..."
    description: "..."
    criticality: "critical|high|medium|low"
    required_evidence_types: ["sast_scan", "sca_scan", ...]
    recommended_evidence_types: ["pr_metadata", ...]
```

### Evidence types

Core: `sast_scan`, `sca_scan`, `secrets_scan`, `dast_scan`, `iac_scan`,
`sbom`, `test_result`, `code_review`, `pr_metadata`, `workflow_run`,
`threat_model`, `release_approval`, `rollback_plan`, `artifact_signature`,
`artifact_attestation`, `generic_attestation`.

AI evidence: `model_card`, `prompt_injection_test_result`, `ai_safety_eval`,
`mcp_tool_inventory`, `ai_training_data_lineage`.

The authoritative list is `EvidenceType` in
`src/evidence_collector/domain/enums.py`, mirrored in the published
[`evidence-bundle.schema.json`](evidence-bundle.schema.json).

## Keeping the files with the bundle (`pack`)

A bundle has the SHA-256 of each file that its evidence came from, but not the file.
CI artifacts expire, and after that nobody can check the hashes. `pack` writes one
tar with the bundle, the reports next to it and those files:

```sh
sdlc-evidence pack output/bundle.json --artifact-root . -o release-evidence.tar
```

It prints the SHA-256 of the archive, and the rest goes to stderr. Give
`--artifact-root` the directory that you gave to `run` or `collect`. The default is
the current directory. The same bundle and files give the same archive, byte for
byte. It is not compressed.

```text
release-evidence/
  bundle.json
  report.md, summary.html   when they are next to the bundle
  raw/<path>                each file, under the path that the bundle has for it
  pack.json                 the digest of the bundle, and the files left out
  SHA256SUMS                the SHA-256 of every other file
```

`pack` compares the files with the bundle first. A file that changed, or a report
that belongs to another bundle, exits `2`. A file that is missing, or that changes
while the archive is written, exits `3`. So does an absolute path, one outside
`--artifact-root`, one with a backslash or a control character, or one that is not in
its shortest form, such as `ci/../a.json`. In all these cases it writes no archive.
For an absolute path, or one with `..` in it, make the bundle again with
`--artifact-root` and with no `..` in the directories that you give to `run` or
`collect`. A report that this version cannot compare is packed, and named on stderr
with the reason that `verify --reports` gives.

### What it leaves out

A report can quote the secret that it found. `pack` leaves six kinds of files
out, and says so on stderr and in `pack.json`:

- the report of a secret scan that is not clean;
- a SARIF, Trivy JSON or GitLab report where a rule about secrets found something;
- a JUnit report where a case about secrets failed, because Gitleaks and other
  scanners write a finding as a failed case;
- a SARIF or GitLab report with results from a scanner that the collector does not know;
- an attestation of a type that `pack` does not know, because it can have any report
  inside. Witness and `cosign attest --type custom` write such attestations. Build
  provenance, SBOMs and the other types that `pack` knows go in;
- a file that the collector could not read in full, such as one with an attestation and a
  line that is not one, or one that only a parser of your own reads. `collection_errors`
  in the bundle says how much it could not read.

`pack` reads each file again to decide this, so the version that made the bundle does not
matter.

`left_out` in `pack.json` has the path, SHA-256, size and reason of each. To pack
one after you read it, pass `--include` with that `path`. `pack.json` then lists it
under `included`.

The other files go in as they were collected, and `pack` says how many. They can
quote source code, environment values, build arguments or requests too.
[Limitations §10c](limitations.md) has the words that make a rule one about secrets,
and the types of attestation that `pack` knows. Read the files before you give the
archive to somebody outside your team.

### For the person who receives it

1. Compare the SHA-256 of the tar with the one that the producer gave you some
   other way, or check its signature with `cosign verify-blob`. The next steps
   only show that the files agree with each other, and somebody who changed all of
   them can make that true.

    ```sh
    sha256sum release-evidence.tar
    ```

2. Extract it in an empty folder, because every archive has the same top folder, and
   check the files:

    ```sh
    python -m tarfile --filter data -e release-evidence.tar .
    cd release-evidence
    sha256sum -c SHA256SUMS
    ```

3. With the collector installed, check the bundle, the reports and the raw files.
   Leave out `--reports` when the archive has no report:

    ```sh
    sdlc-evidence verify bundle.json --reports --consistency --artifact-root raw
    ```

Keep the extracted files out of the directories that you give to `run` or `collect`.
They would be read as evidence of the next release.

The SHA-256 of the tar is not a value for `verify --expected`. That option takes
the digest of the bundle, which is `bundle_sha256` in `pack.json`.

`verify --artifact-root` exits `3` when the producer left a file out, because the
file is not there. Look for its path in `left_out`: the SHA-256 there is the one
that `bundle.json` has for the file. A missing file that is not in `left_out` was
removed later, or this system could not extract it. `verify --reports` also exits `3`
when another version of the collector wrote a report and this one cannot compare it.

## Comparing bundles

`sdlc-evidence compare before.json after.json` reports what changed but never
fails a build, and no workflow in this repository runs it. What CI does enforce
is the structural-determinism gate: it rebuilds the sample bundle and compares
the normalized SHA-256 across runs and operating systems. When the two bundles
were evaluated against different control catalogs (different SHA-256),
`compare` names both catalogs and marks each control change `(catalog)`, since
the movement may come from the catalog rather than the evidence. The JSON
output carries the same facts under `catalog` and `controls.catalog_drift`. If
either bundle records no catalog (bundles made before catalog provenance was
recorded), `catalog.changed` is `null` and the table warns that control changes
cannot be attributed.

## SLSA verification summary

`statement --predicate-type vsa` writes the verdict as a
[SLSA Verification Summary Attestation](https://slsa.dev/spec/v1.2/verification_summary)
(VSA). Its subject is the artifact of the release. The other types are about the
bundle.

```bash
sdlc-evidence run ... --artifact-digest "sha256:$(sha256sum dist/app.whl | cut -d' ' -f1)"
sdlc-evidence statement output/bundle.json --predicate-type vsa \
  --resource-uri pkg:pypi/your-package@1.2.3 -o vsa.intoto.json
cosign attest-blob --statement vsa.intoto.json --bundle vsa.sigstore.json
```

The last line is for cosign 3. Version 2.6 also needs `--new-bundle-format`, and
older ones have no `--statement`.

Only `run` has `--artifact-digest`. The GitHub Action, the reusable workflow and
the GitLab component have no input for it. The digest is what you type: the
collector does not hash the artifact, and it does not compare the digest with
the provenance, the SBOM or any attestation in the bundle.

`--resource-uri` is the address that consumers fetch the artifact from. They
compare it as text, so give it exactly as they use it. It is written to the
document as you give it. User information right after the `//` is refused. A
credential anywhere else in the URI is not noticed, for example in a presigned URL
or in the `download_url` of a purl.

A VSA can only say `PASSED` or `FAILED`. Only a `ready` release is `PASSED`, so a
`conditional` one is `FAILED`, with a warning. The exit code is `0` in both cases.

For a `PASSED` document, `verifiedLevels` has one entry for each control that was
met and `SDLC_EVIDENCE_RELEASE_READY`. A control that is not there was waived. Its id
is in the annotation `sdlcEvidenceBundle` of the subject, as `waivedControls`, next to
the digest that `verify` prints for the bundle, and `statement` warns about it. A
control in neither list means that the bundle contradicts itself, and
`verify --consistency` shows where. `actions/attest` takes only the predicate
([attesting the evidence](github_action.md#attesting-the-evidence)) and writes a
subject of its own, so what it signs does not have the annotation.

Before you rely on a VSA from this tool, check:

1. the signature, from the one signer you expect, together with the `verifier.id`
   `https://github.com/lucashgrifoni/secure-sdlc-evidence-collector/release-verdict`.
   That id names the tool. Anyone can run it, so the id alone proves nothing;
2. the SHA-256 of the file you have, against the subject;
3. `resourceUri`, against the address you fetched the file from;
4. that `verificationResult` is `PASSED`, and that `verifiedLevels` has
   `SDLC_EVIDENCE_RELEASE_READY` and `SDLC_EVIDENCE_<control id>_PASSED` for each
   control you require. The first one alone can mean that every control was waived;
5. `policy.digest`, against the SHA-256 of the control catalog you expect. A weak
   custom catalog gives `PASSED` too;
6. `timeVerified`, for the age of the verdict.

`slsa-verifier verify-vsa` does 1 to 4 for a DSSE envelope signed with a key, the
last part with `--verified-level`. It compares the digest that you pass, so hash the
file yourself. It does not read a Sigstore bundle: sign with `--key` and give it the
envelope inside, from `jq .dsseEnvelope vsa.sigstore.json`. `cosign verify-blob-attestation` checks only
the signature, the file and the type, and accepts a `FAILED` document.

`policy.uri` is the digest of the catalog again, as an
[RFC 6920](https://www.rfc-editor.org/rfc/rfc6920) name: `ni:///sha-256;` and the
digest in base64url without padding. It names the file and is not an address to
open. To get both values from a catalog:

```bash
sha256sum catalog.yaml   # policy.digest
openssl dgst -sha256 -binary catalog.yaml | openssl base64 -A | tr '+/' '-_' | tr -d '='
```
