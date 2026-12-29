# Upgrading

Changes that can alter what a pipeline sees: verdicts, exit codes, outputs,
recorded bundle content and CI surface behavior. The newest release is at the
top. [CHANGELOG.md](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/blob/main/CHANGELOG.md)
lists every change. The [4.0.0](#400) and [3.0.0](#300) migrations are at the
end of this page.

## 4.4.0

### Locks left by a killed process

A write no longer exits `3` because of the lock of a process that was killed on
the same machine. It takes the lock over and logs a warning that names the
process and the files it left. A lock left by 4.3.x is still refused, so delete
that one by hand, once. The refusal of a lock in use shows the `pid`, `host` and
`started` of its writer.

### Strict inputs and new warnings

`--strict-inputs` on `run`, `collect` and `evaluate`, and `strict-inputs` in the
Action and the reusable workflow, exit `3` and write nothing when an input is
not evidence for this release. It is off by default, and no exit code or verdict
changes without it. What changes for everyone:

- A SARIF file, a Trivy JSON report or a SLSA provenance that names another
  commit than `--commit-sha` is reported. Its evidence gets a longer `summary`
  and two metadata keys, `declared_commits` and `release_commit_match`, so a
  bundle that holds one has a new structural digest. Files that name the release
  commit, or none, keep their exact record. A Trivy report of another commit
  that has no findings gives no evidence, so it is listed in `collection_errors`.
- The file that `collect` writes has a new key, `ignored_files`, with the files
  that matched no parser. `evaluate` lists them too, and accepts files without
  the key.
- Files in `--attestations-dir` and `--exceptions-dir` that are not `.yaml`,
  `.yml` or `.json` are listed among the files that matched no parser, except a
  README. They were skipped without a word. The console line no longer says
  `in --artifacts-dir`, and a `.gitkeep`, `.keep` or `.gitignore` is not listed
  from any directory.
- `run` and `collect` warn when they record absolute local paths and
  `--artifact-root` was not given.
- `collect` with no input directory says that the evidence file is empty. It
  still exits `0`.
- The log warns about an attestation or a waiver over 1 MB.

New events under `--json-logs`: `evidence_commit_mismatch`,
`absolute_path_recorded`, `no_evidence_source` and `collect_failed`. The
`artifact_ignored` event can now come from `evaluate` as well.

### Emoji in JSON and file names that are not UTF-8

- A JSON attestation, waiver or catalog can hold an emoji written as two escapes,
  `\ud83d\udc4d`, which is how many tools write one. Such a file was refused, or
  ended the run with exit `3`. An approval that did not count for this reason
  counts now, so a verdict can improve.
- Half of such a pair, as in a text cut in the middle, and a byte of a file name
  that is not UTF-8 are recorded as U+FFFD, the replacement character. Either one
  could end the run with exit `3` and no bundle.
- With `--artifact-root`, the reason of a file that cannot be opened no longer
  has the absolute path when the name of the file has a line break.

### `exceptions validate --catalog`

A new option. With it, a waiver for a control that the catalog does not have is
invalid, and the command exits `3`. Use it before a commit, where a wrong
`control_id` is cheap to correct. `--catalog catalog` is the default catalog.
Without the option the command accepts what it accepted before.

### Reports and the OSCAL catalog

- The counts of a record have one order in `report.md` and `summary.html`:
  severities first, then the totals of tests, then any other name. A report that
  `enrich` writes again had them in alphabetical order.
- Both reports name the collector version and the digest of the bundle, the one
  that `verify` prints. The bundle does not change. A tool that compares reports
  of two releases sees the two new lines.
- `verify --reports` checks that the `report.md` and `summary.html` next to a
  bundle are the ones that the bundle renders. It exits `2` when one is not, and
  `3` when there is none or when it cannot tell, as with reports made before
  4.4.0.
- `verify --consistency` checks that the summary, gaps and verdict follow from the
  rest of the bundle, and exits `2` when they do not. Without the option, `verify`
  reads a bundle that contradicts itself as before.
- `verify` with no other option says on stderr that it compared nothing, and
  still exits `0`. In the JSON logs the text is in `warnings`. A job that runs it
  to check a bundle needs `--expected`.
- `verify --artifact-root DIR` compares the files that the evidence was collected
  from with the hashes in the bundle. It exits `2` when one changed, and `3` when
  one is missing or none can be compared.
- `enrich` writes the reports next to the bundle again whenever it writes the
  bundle, because they name its digest. It used to do that only when the verdict
  changed, so an edit made by hand to a report is now lost.
- The documents made from a bundle name its digest too: `bundle_sha256` in the
  OSCAL assessment results and in the GUAC container, `bundleSha256` in the
  properties of the SARIF run, and `tooling` in the OpenVEX document, which also
  has the collector version. The in-toto statement already had it as its subject.
- The catalog that `oscal` writes has three more properties in its metadata,
  `catalog_origin`, `catalog_name` and `catalog_sha256`, with the values that a
  bundle records. Its `last-modified` date comes from `SOURCE_DATE_EPOCH` when
  that variable is set, so two exports of one catalog can be the same file.

### More than one `--evidence`

`evaluate` and `bundle` merge the files when `--evidence` is given more than
once. They used to read the last one and say nothing about the others, so a
command that repeated the option gets more evidence now, and its verdict can
change. Two different records with one evidence id exit `3`.

### `evaluate --verify-artifacts`

The new option compares the artifacts with the hashes in the evidence. It is
off by default, and without it `evaluate` reads no artifact, as before.

`collect` prints one more line, the SHA-256 of the evidence file, and the
`evidence_collected` event has it as `sha256`.

### `pack`

A new command. It writes one tar with a bundle, the reports next to it and the
files that the evidence was collected from, and prints the SHA-256 of the archive.
It leaves out reports with findings about secrets, results of a scanner that the
collector does not know, attestations of a type that `pack` does not know, and files
that the collector could not read in full, unless `--include` names the file. It packs the
others as they were collected ([limitations §10c](limitations.md)).
See [the CLI reference](cli-reference.md#keeping-the-files-with-the-bundle-pack).

### `statement --predicate-type witness` and `slsa-provenance`

Both values are deprecated. They still write the same files and exit `0`, and
`statement` now warns about them on stderr. In the JSON logs the text is in
`warnings`. The bundle is neither a Witness attestation nor build provenance, and
a policy that reads only `predicateType` can take it for one of them.
Use `evidence-bundle`, the default, or `svr`, and change the type that your
policy expects. A later major version may remove the two values.

### `statement --predicate-type vsa`

The new type writes the verdict as a SLSA Verification Summary Attestation about
the artifact of the release. It needs `--resource-uri` and a bundle made with
`run --artifact-digest`. A `conditional` release is `FAILED` in it. How to sign
and check one is in the
[CLI reference](cli-reference.md#slsa-verification-summary).

A VSA that this tool wrote is not evidence. One that is left in `--artifacts-dir`
is listed among the ignored artifacts. Earlier versions do not know that. Up to
4.3.6 they take the `.json` file of a `ready` release as evidence of an
attestation. 4.3.4 and older take the wrapped forms too: a response of the GitHub
attestations API or of npm counts as an attestation even when the VSA in it is
`FAILED`, and a DSSE envelope or a Sigstore bundle is recorded as a generic
attestation. Keep these files out of the input directories of those versions.

### `vex --author`

The new option names the individual or organization that answers for an OpenVEX
document, which the specification requires. The `@id` of a document with an author
is another one for each author and each version of the collector. Without the option
the author is still `secure-sdlc-evidence-collector` and the `@id` does not change.
The command now says on stderr that the author is the collector, and still exits
`0`. In the JSON logs the text is in `warnings`.

### Exit codes when nobody reads stderr

A command whose stderr is closed, or is a pipe with no reader, now exits with its own
code. Before, it could exit `120` or `1` instead, and `1` is the code of a
`conditional` verdict. The text of a usage error with a closed stderr no longer goes
to stdout. A stderr that goes to the null device, or to a file that can be written,
was never affected.

### JSON files of other tools

The collector recognises a JSON report by its keys, and other tools use some of the
same names. These files were taken for a format that they are not:

| File | Was recorded as |
|---|---|
| `bandit -f json`, `semgrep --json`, `tfsec -f json` and other files with a list called `results` | A passed `sca_scan` with no findings, even when the tool had found some |
| OpenAPI documents, answers of the SonarQube web API and Nexus IQ reports, which have the key `components` | A CycloneDX `sbom` |
| The result of a Cypress run saved as JSON, which has a list called `runs` | A passed `sast_scan`, even when tests had failed |

They are now listed among the ignored artifacts, and a release that counted on one can
lose the control that it met. With `--strict-inputs`, such a file ends the run with
exit `3`. For the scanners, give the SARIF report instead, and for Cypress the JUnit
report. OSV, CycloneDX, SPDX and SARIF reports are read as before.

### Statements of this tool that were signed as a whole file

`cosign attest --predicate` and `actions/attest` put the file that they get inside a
new Statement. When that file was the whole output of `statement`, or its envelope,
the next run could take the result for an attestation of the artifact, and a
`conditional` release could become `ready`. It is now listed among the ignored
artifacts, as the file itself is. With `--strict-inputs`, it ends the run with exit
`3`. A release that counted on one can lose the control that it met.

### Files with two attestations of one artifact

`gh attestation download` writes one line for each attestation of an artifact. When the
artifact was built twice, its two SLSA provenances had the same evidence id, and `run`
ended with exit `3` and no bundle. Each one is now a record, and the id of the second
ends in `-2`. Two release attestations of one subject had the same problem.

### Reports of IaC scanners

These reports are now `iac_scan`:

- the `sast` report of a scanner that reads infrastructure code, in GitLab format. The
  IaC scanning template of GitLab writes one with KICS, and `checkov -o gitlab_sast`
  writes one too. They were `sast_scan`;
- the SARIF of Snyk IaC, which was `sca_scan`;
- the SARIF of TFLint, Kubescape, KubeLinter and Hadolint, which was `sast_scan`.

A release that relied on one of these alone for SSDF-PW.7 or SSDF-PW.4 now shows that
control as missing. Add a scanner of the source code or of the dependencies. The ids of
the SARIF records start with `iac-`.

### SBOMs inside attestations

A CycloneDX or SPDX document inside an in-toto attestation in `--artifacts-dir` is now
recorded as an `sbom`. `cosign attest-blob --bundle`, `cosign download attestation`,
`actions/attest` with `sbom-path`, `gh attestation download` and a local export of BuildKit
give such files. They were a `generic_attestation` with the status `unknown`, which meets no
control.

- A release whose only SBOM is in an attestation can go from `not_ready` to `ready` or
  `conditional`.
- The record is the one that the SBOM gets as a file, but its subject is still the first
  subject of the attestation. The name that the SBOM has for itself is in
  `metadata.sbom_subject`. The id starts with `sbom-` where it started with `stmt-`, so a
  bundle with such a file has another structural digest.
- The signature is still not checked. The summary of the record says `from an unverified
  attestation`, and the subject is not compared with `--artifact-digest`. The signed SBOM of
  a base image counts too, so give only the attestations of the release.
- A VEX, a CBOM or a CycloneDX declaration that lists no software stays a
  `generic_attestation`, although it comes under the predicate type of an SBOM. The warning
  now gives the reason. A CBOM that lists libraries too counts as an SBOM, as it does when it
  is a file.
- `vex` and `enrich` read the CVEs in such an SBOM. A release evaluated with
  `--risk-mode epss-weighted` can become `not_ready` when `enrich` finds one of them in the
  KEV catalog. `vex` does not take the `analysis` that the SBOM has for a CVE, which it does
  take when the SBOM is a file.

### A VEX or a CBOM is not an SBOM

CycloneDX writes a VEX, a CBOM and a declaration of conformance in the format of an SBOM,
and SPDX 3 a VEX. Such a file counted as the SBOM of the release even when it listed no
software. It no longer does:

- A release with such a file and no SBOM goes from `ready` to `not_ready`, exit `2`, in the
  default catalog. The log names the file. Add the SBOM of the release next to it.
- The record is still an `sbom` with the same id. Its `status` is `unknown`, where it was
  `generated`, and its `summary` gives the reason, so a bundle with such a file has another
  structural digest.
- A VEX that lists the affected components, a CBOM that lists libraries and an SBOM with no
  components count as before.
- `enrich` and `vex` read the CVEs of the file as before. A waiver for the missing SBOM does
  not turn them into `not_affected`.

### Requests to GitHub that fail

- `run` says in one line which pull request or workflow run it could not read, and
  why. It still exits `3`. Under `--json-logs` the `error_type` of that
  `command_failed` event is `CodeHostError`. It was the class of the HTTP library,
  for example `HTTPStatusError`. Code that calls `GitHubCollector` gets the new
  exception too, which is an `OSError`.
- Blanks and line ends around `GITHUB_TOKEN` are not sent, so a token read from a
  file with a line end works. Up to 4.3.6 it ended the run, and the error message
  showed the token. If a log has a line with `Illegal header value`, revoke the token
  in it, unless it was the token of a workflow job, which expires with the job.
- A token with a blank, a line break or a character outside ASCII in the middle exits
  `3` before any request.
- A proxy URL that cannot be read exits `3` with a message that names the variables.
  Up to 4.3.6 the message could show a part of the password.
- `GITLAB_TOKEN` is checked the same way in `GitLabCollector`.

### Who approved a pull request

`run --pull-request` counts an approval only when its author can write to the repository
now. Up to 4.3.6 it counted the approval of any account.

- When no other approval is left, the record is `failed`. A release that relied on it
  becomes `not_ready` with the default catalog, exit `2`. The number is in
  `ineligible_approvals`, and the log says it.
- If such a review is enough for your project, record it in a `code_review` attestation.
- GitHub says who can write only to a caller with a token. Without `GITHUB_TOKEN` a review
  that passed before is `unknown`, which meets no control. The GitHub Action always passes
  a token.
- The question is one more request, to the GraphQL API of GitHub. If GitHub refuses it or
  does not answer, the run exits `3`. If GitHub answers and does not say who can write, the
  review is `unknown` and the approvals are in `unverified_approvals`.

A review with enough approvals by accounts that can write has the same record as before.

### The pull request of a tag

`--pull-request`, and the `pull-request` input of the GitHub Action, also take `auto`. It
reads the pull request whose merge commit or last commit is the release commit, so a job
that runs on a tag needs no number. When there is none, or more than one, no code review is
recorded and a warning says so. A number works as before.

## 4.3.6

### YAML inputs

Attestations, exceptions and control catalogs are now read the same way with
every PyYAML version that the package accepts.

- With PyYAML 6.0.4 or 6.0.5, a merge list could take the value of the wrong
  mapping. In `<<: [*strict, *relaxed]`, where `relaxed` merges `strict` too,
  the values of `relaxed` won. A critical control in a catalog written like that
  became a medium one, and a missing threat model gave `conditional` instead of
  `not_ready`. The first mapping of the list wins again, which is the YAML rule.
  Two `<<` keys in one mapping both count again too: 6.0.5 used only the last.
  A `pip install` of 4.3.5 or older gets PyYAML 6.0.5 today, so run `evaluate`
  again if your files use merge lists. The Docker image and the GitHub Action
  of 4.3.5 have 6.0.3 and are not affected.
- A base-60 integer such as `1:30:00` is refused when it has more than 1000
  places. So is any integer of more than 4300 digits, also in hexadecimal, octal
  or binary. An attestation or exception with one is listed in
  `collection_errors`, and a catalog with one gives exit code `3`.
- A number too large to convert no longer ends the run without naming the file.
  It is reported like the numbers above.

## 4.3.5

### garak reports

Every report garak writes was recorded as `passed` with high confidence,
whatever garak concluded, because the parser looked for fields that no garak
version writes. The verdict now comes from garak's own `eval` records, so
`AI-PROMPT-INJ` in `catalog-ai.yaml` can change for the same report.

- A probe with a hit makes the evidence `failed`.
- A report with no hit that does not cover the whole run is `invalid`: the run
  was interrupted, a line could not be read, or a detector evaluated no output
  of a probe.
  The summary and `metadata.incomplete` say why, and an unreadable line is also
  listed in `collection_errors`.
- `metadata.probes[].attempts` and `metadata.total_attempts` count the outputs
  garak evaluated. Each attempt used to be counted twice.
- The evidence names the model under test in `subject_ref` and
  `metadata.ai_model_id`, and its `evidence_id` changes with it.
- Bundles with a garak report get new structural digests. Re-pin
  `verify --expected` after regenerating them.

### This tool's own Statements

A Statement written by `sdlc-evidence statement` is not evidence, with any
`--predicate-type`. It is listed among the files that matched no parser, like
the gap log of `sdlc-evidence sarif`. That holds for the Statement as exported,
signed, or inside the `attestations` list that the GitHub API returns.

An SVR left in `--artifacts-dir` used to come back as an `artifact_attestation`
and satisfy the controls that ask for one, even when the release it described
was `not_ready`. `SSDF-PW.6` and `SSDF-PS.3` in `catalog-ssdf-1.2.yaml` were
among them, and so were controls in the OSPS, FedRAMP and AI catalogs. Those
controls now need an attestation from somewhere else.

### Files in the input directories

Inputs that were already collected keep their evidence and digests. These cases
change:

- A line of an in-toto `.jsonl` that is not JSON, a record in it that holds no
  Statement, and an attestation without a required field are named in
  `collection_errors`. So is a PyPI or npm attestation that cannot be decoded.
  They were left out without a word, and the rest of the file was collected as
  it still is. A pipeline that fails on `collection_errors` can stop on them.
- A `.jsonl` record with U+2028, U+2029 or U+0085 inside a string is collected.
  It was split in two and lost.
- An XML file that is not a JUnit report, such as a `pom.xml` or a coverage
  report, is listed among the files that matched no parser. It was a collection
  error.
- A producer, version, subject or summary longer than its field is cut, and the
  whole value is in `metadata.full_values` when no other metadata key has it.
  The file was refused, and in a merged SARIF the runs after it were lost too.
- `--workflow-run` works for a workflow whose name has more than 60 characters.
  The run ended without a bundle.
- The `reason` of a UTF-16 file says how to save it as UTF-8. The wording also
  changes for a number of more than 4300 digits, for JSON nested too deeply, for
  a JUnit report in an XML namespace and for a garak report that is not UTF-8.

### Commands that read a bundle

`vex`, `sarif`, `statement`, `guac`, `enrich`, `oscal`, `verify` and `compare`
now load the bundle through the same code, so a bundle they cannot use is
reported the same way by all of them. The exit code is still `3`, and the
digests that `verify` and `statement` compute do not change.

- Under `--json-logs` the `<command>_failed` event of a bundle that could not be
  loaded always carries `bundle`, `error_type` and `reason`. `error_type` is
  new; `bundle` was missing in `oscal` and `compare`, and for a schema mismatch
  in `vex`, `sarif`, `statement` and `guac`.
- `reason` starts with `Could not read <path>:` or
  `Bundle <path> does not match the current schema:`. `vex`, `sarif`,
  `statement`, `guac` and `enrich` gave only the parser message for an
  unreadable file, and `verify` and `compare` used texts of their own.
- `oscal --kind assessment-results --bundle` with a path that does not exist
  names that path instead of saying that `--bundle` must exist.
- A bundle or an evidence file that repeats a key inside one JSON object is
  still accepted, and the last value is still the one used. It now logs a
  warning that names the key.

### `vex`

A published VEX document is a claim about a product, and some of these claims
had no source. The `@id` of a document changes with its content.

- `not_affected` no longer gets `vulnerable_code_not_in_execute_path` when nobody
  said so. The statement has the justification of its source, or the text of the
  source in `impact_statement`, or `The source gives no justification.` This
  covers `--consume`, an analysis inside the SBOM and a waiver, whose text was
  already in `impact_statement`.
- The justification of a CSAF document is read from its `flags`. It was ignored,
  and Red Hat's `vulnerable_code_not_present` became
  `vulnerable_code_not_in_execute_path`.
- A consumed `affected` statement has an `action_statement`, which OpenVEX
  requires.
- The notes of a CSAF statement have the threat its source gives for that
  product. They had the first threat of the vulnerability, even when it was
  about other products.
- CSAF `recommended` is `fixed`. It was `affected`, and it names the versions
  that have the fix. A version that is also in another list, such as
  `known_affected`, keeps the status of that list.
- An OpenVEX statement with the CVE id only in `aliases` is used, and so is a
  CycloneDX one with the CVE id only in `references`. All the statements of
  `govulncheck` were dropped.
- `status_notes` has the name of the consumed file and not its path, so the
  document no longer depends on the folder the command ran in.
- The console names the consumed statements that cannot be used, and
  `vex_emitted` counts them in `rejected`. The new `applied` says how many of
  the `consumed` ones are in the document. With `--policy first-wins` the
  console said they were merged when they were not.
- A CSAF vulnerability can give more statements than before, one for each
  reason, so `skipped` can be higher.

### Output files

- A command whose output would replace a file it read exits `3` and leaves that
  file as it was. `sdlc-evidence sarif bundle.json --output bundle.json` replaced
  the bundle and exited `0`, and so did `vex`, `statement`, `guac` and `oscal`.
  `collect --output` could replace the SBOM it had just read, and
  `run --output-dir` an evidence file called `bundle.json`. `enrich` still writes
  the bundle in place, `evaluate` can still write over its `--evidence` file, and
  an earlier output of this tool in an input directory can still be written again.
- On Windows, a read-only output left a copy of the previous file next to the new
  one, for example `.bundle.json~o13e6bb` with the verdict of the previous
  release. The copy is deleted now.
- On Windows, a path that is too long says so. It was reported as
  `No such file or directory`.

### `evaluate` and `bundle`

- An evidence file with the same record twice, for example two `collect`
  outputs merged into one, is evaluated with one copy, as `run` does. It used
  to exit `3`. Two different records under one evidence id still exit `3`.
- `collection_errors` that is not a list, and two records under one id, are
  reported as `evaluate_failed` with the file name. They were a bare
  `TypeError` and `ValidationError` under `command_failed`.
- A top-level key other than `evidence` and `collection_errors` is still
  ignored, and now logs a warning: a misspelled `collection_errors` used to
  produce a bundle that recorded no failure at all.
- The `evaluate_failed` event also carries `evidence` and `error_type`.

### EPSS and KEV feeds, and control catalogs

`enrich` attaches the same intelligence and reaches the same verdict for the
same feeds. What it reports changes:

- `cves_in_kev` in the `enrich_completed` event, and `kev=` on the console,
  count a CVE once. A CVE that three scanners reported counted three times, so
  the number could be higher than `distinct_cves`.
- `distinct_cves` in the event, and `cves=` on the console, count only CVE ids.
  Other ids in `cve_ids`, such as `GHSA-`, were counted too.
- The console names CVEs that the EPSS feed has no score for, and the event says
  how many there are in `cves_without_epss`.
- The log warns about an EPSS feed with CVE rows that cannot be read, and about
  one that does not end with a newline, which is how a cut plain CSV looks. The
  rest of the feed is used, as before.

Three inputs have a size limit and end the command with exit `3` past it: 50 MB
for an EPSS feed once decompressed, 25 MB for a KEV catalog, and 25 MB for a
control catalog given with `--catalog`. On 22 December 2026 the published EPSS
feed had 13 MB decompressed and the KEV catalog 2 MB.

### Controls that only recommend evidence

`SSDF-PS.4` and `SSDF-PO.6` in `catalog-ssdf-1.2.yaml`, `OSPS-SA-03.02` and
`OSPS-BR-02.01` in `catalog-osps-baseline.yaml`, and any control of your own
with no `required_evidence_types` are still `partial` when the recommended
evidence is missing. Their rationale now says that the control requires no
evidence. It used to say that required evidence was present, even for a release
with no evidence at all. The rationale is part of what is hashed, so the digest
of such a bundle changes too. Older bundles still verify.

### Waivers

The same waivers apply to the same releases, and no exit code changes. What the
tool says about them does:

- `run` and `evaluate` list the waivers to check, on the console and as
  `waiver_warning` events. One that waived a control is listed when it has no
  `scope`, so it covers every application and release, or when it lasts more
  than 92 days. One that is in force for the release is listed when it names a
  control the catalog does not have, such as `SSDF-PW-7` for `SSDF-PW.7`. It
  waived nothing, and nothing said why.
- `report.md` and `summary.html` have the same texts next to each waiver.
- `exceptions validate` and `exceptions list` mark a waiver with no scope and one
  that lasts more than 92 days. Their events have the texts in `warnings`.
- `exceptions validate` and `exceptions list` go on after a file they cannot
  open, and report it like a file they cannot parse. They stopped there.

### Error messages

The exit code of a bad input is still `3`. What the command prints changes, and
so do `error_type` and `reason` in the `command_failed` event:

- A control catalog that cannot be used is named, whatever is wrong with it, and
  `error_type` is `ParseError`. It was `UnicodeDecodeError`, `RecursionError`,
  `ValueError` or `ValidationError`, and only some of the messages had the file.
- A rejected `--commit-sha` says what one looks like. That one and any other
  rejected value of the application or the release are named by their option, and
  `error_type` is `BadParameter`. It was a `ValidationError` about a field such
  as `ReleaseContext.commit_sha`.
- A file that cannot be read or written is reported without the class of the
  exception in `reason`, and without the advice to run again with `--verbose`.
- `--json-logs` after the command is still refused. The answer is an event on
  stdout instead of text on stderr, and it says that the option goes before the
  command.

### Text from the inputs in the terminal

A waiver, a report or a file name could change what the terminal shows, and
could run a command of GitHub Actions or Azure DevOps in the log of a job.
`bundle.json`, the reports and the exit codes do not change. The terminal and
the logs do:

- A control character is spelled out, for example `\x1b` or `\n`.
- The first character of a command is spelled out too: `##[error]` is shown as
  `\x23#[error]`, and a line that would start with `::error::` starts with
  `\x3a:error::`.
- In the JSON events these characters are JSON escapes, so a parser reads the
  same values as before.
- `[red]` and `:key:` in a path are printed as written. The first used to
  disappear and the second became an emoji.

### Which control catalog is in use

- `--catalog catalog-ssdf-1.2.yaml` no longer prints a warning when it selects
  the bundled catalog, and neither do the other bundled names except
  `catalog.yaml`. A file with one of these names in the working directory is
  still used instead of the bundled catalog, and that now prints a warning.
  `./catalog-ssdf-1.2.yaml` means the file and prints none.
- `run`, `evaluate` and `bundle` print a `Catalog` row when the catalog is not
  the default one.
- `bundle_built` has two new keys, `catalog` and `catalog_origin`.

## 4.3.4

### Opt-in profiles

- **`--profile cra-2026`**: follows ENISA SRP glossary 1.8 (was 1.7).
  `metadata.cra.srp_glossary_version` is `1.8` and `srp_glossary_date` is
  `2026-12-21`. 1.8 keeps the 1.7 field IDs and required fields, so
  `missing_field_ids` and the verdict do not change.
- Bundles produced with this profile get new structural digests. Re-pin
  `verify --expected` after regenerating them. The default catalog and runs
  without `--profile` are unchanged.

## 4.3.3

### Opt-in profiles

- **`--profile fedramp-20x` and `catalog-fedramp-cr26.yaml`**: the CR26 pin
  moves from 2026.11.02.01 to version 33 (commit `43e916b3`).
  `metadata.fedramp.ruleset_version` is `33`; `metadata.fedramp.ruleset_commit`,
  the catalog descriptions and `catalog.sha256` change. Version 33 adds
  `varies_by_class` to the six KSIs and keeps their statements, so evidence
  rules and verdicts do not change.
- Bundles produced with this profile or that catalog get new structural
  digests. Re-pin `verify --expected` after regenerating them. The default
  catalog and runs without `--profile` are unchanged.

## 4.3.2

### Opt-in profiles

- **`--profile cra-2026`**: follows ENISA SRP glossary 1.7 (was 1.6).
  `metadata.cra.srp_glossary_version` is `1.7` and `srp_glossary_date` is
  `2026-11-27`. 1.7 keeps the 1.6 field IDs and required fields, so
  `missing_field_ids` and the verdict do not change.
- Bundles produced with this profile get new structural digests. Re-pin
  `verify --expected` after regenerating them. The default catalog and runs
  without `--profile` are unchanged.

## 4.3.1

### Opt-in profiles

The default catalog and runs without `--profile` are unchanged, so their
bundles and structural digests stay the same.

- **`--profile cra-2026`**: follows ENISA SRP glossary 1.6 (was 1.5).
  `metadata.cra.srp_glossary_version` is `1.6` and `srp_glossary_date` is
  `2026-10-21`. `v26a` no longer appears in the vulnerability
  `missing_field_ids` at 72h or in the final report, and `i38` no longer
  appears in the incident list at 72h. A context may now fill field `7a`.
  The verdict does not change.
- **`--profile fedramp-20x` and `catalog-fedramp-cr26.yaml`**: the CR26 pin
  moves from 2026.10.13.01 to 2026.11.02.01 (commit `64fa7695`).
  `metadata.fedramp.ruleset_version`, `metadata.fedramp.ruleset_commit`, the
  catalog descriptions and `catalog.sha256` change; evidence rules and
  verdicts do not.
- Bundles produced with these profiles or that catalog get new structural
  digests. Re-pin `verify --expected` after regenerating them.

### Malformed scanner and test files

Statuses and verdicts do not change. Three kinds of malformed input that were
read silently are now recorded at `low` confidence, with the problem in the
evidence metadata and a warning on the console and in NDJSON logs:

- a GitLab Security Report whose `vulnerabilities` array holds entries that
  are not objects (`metadata.gitlab_skipped_entries`), or whose `scan.status`
  is missing or neither `success` nor `failure`;
- a JUnit suite whose `tests`, `failures`, `errors` or `skipped` attribute is
  not a whole number (`metadata.unreadable_count_attributes`); the test cases
  still decide that count;
- a SARIF result whose `level` is not one of `none`, `note`, `warning` or
  `error` (`metadata.invalid_level_count`); it is still counted as medium.

A bundle built from such a file gets a new structural digest.

## 4.3.0

### GitHub Action

- Bundles record the release lineage. `tag` is the pushed tag,
  `pipeline_run_id` is `github.run_id` and `build_id` is
  `github.run_id`-`github.run_attempt`. The `branch` default is the pull
  request's source branch, the pushed branch, or the repository's default
  branch on a tag push; it used to be `github.ref_name`, the tag name on a
  tag push and `<number>/merge` on a pull request. These fields are inside the
  structural digest, so the digest of an Action-produced bundle changes and
  now differs from run to run. Set `pipeline-run-id: ""` and `build-id: ""`,
  and `branch` explicitly, to keep comparing digests across runs. The
  verdict does not change.
- On Python 3.12 and 3.13 the Action installs its dependencies from the
  hash locks it ships (`--require-hashes`), so exact versions land in the
  job's Python instead of the newest versions in range. Other Python versions
  keep the old behavior and print a notice.
- The collector process gets `GITHUB_TOKEN` only when `pull-request` or
  `workflow-run` is set. Otherwise the variable is empty for that step, also
  when the job sets it.
- `fail-on: none` is new: observe mode. Verdict exits `1` and `2` become `0`;
  exit `3` still fails the step. The existing values behave as before.
- A missing `artifacts-dir` or `attestations-dir` is still skipped, now with
  a notice (default value) or a warning (any other value) naming it.
- `version: 4.2.0` is read as the tag `v4.2.0`. It used to point at a ref
  that does not exist and the install failed.
- New outputs: `controls-waived`, `controls-not-applicable` and
  `collection-errors`. The job summary changed: a Not applicable column,
  missing critical and missing high evidence on separate lines, collection
  warnings, and the path of `report.md`.
- Python runs with `-P`, so modules in the working directory are no longer
  importable from the Action's steps.
- On macOS runners the outputs are set on every run that wrote a bundle.
  They used to be empty when the collector finished within the second it
  started in, because the bash that macOS ships compares file times in whole
  seconds.

### Reusable workflow

- The bundle and report are uploaded also when the run fails, including a
  `not_ready` release. Nothing is uploaded when the run wrote no bundle
  (exit `3`, or a failed earlier step); the job has already failed by then.
- New inputs: `fail-on` (default `not_ready`, the value that was hard-coded,
  plus `none`), `environment` (default `production`, the value recorded
  before), `artifact-name` to download scanner output from an earlier job,
  `tag`, `pipeline-run-id`, `build-id`, `harden-runner` (default `true`) and
  `install-from-checkout` (default `false`). The `branch` default and the
  recorded lineage changed as for the Action above.
- New outputs: `release-status`, `coverage-score`, the control counts and
  `collection-errors`.
- An empty `collector-version` prints a notice; it still installs the latest
  release.
- Python runs with `-P` here too, so modules in the caller's checkout are no
  longer importable from the workflow's steps.
- The job runs on `ubuntu-24.04` instead of `ubuntu-latest`.

### GitLab

- `examples/gitlab-ci/secure-sdlc-evidence.yml` is deprecated in favor of
  the CI/CD Catalog component. It behaves as before.
- GitLab Security Reports (schema 15) are read as scan evidence. A
  `sast`, `secret_detection`, `dependency_scanning`, `container_scanning`
  or `dast` report in `--artifacts-dir` becomes one `sast_scan`,
  `secrets_scan`, `sca_scan` or `dast_scan` record; up to 4.2.0 these files
  were listed as matching no parser. A pipeline that already supplies them
  gets new evidence, so its verdict can change in either direction: a
  control that was missing can now be met, or fail on a critical or high
  finding, on any detected secret, or on a report whose `scan.status` is
  `failure`. Other GitLab report types are still listed as matching no
  parser. `sdlc-evidence plugins` lists a new built-in parser, `gitlab`.

### Scanner results are read as the scanner reported them

Verdicts can get stricter on unchanged scanner files. The sample release
is unaffected: its bundle digest and its `ready` verdict stay the same. A
bundle built from a scanner file that one of these changes touches gets a
different digest, so refresh any `verify --expected` pin for it.

- SARIF results with no `level` take the level of the rule they reference
  (`defaultConfiguration.level`), then `warning`, as SARIF 2.1.0 §3.27.10
  says. Real Semgrep, Gitleaks and KICS output is written this way, so an
  `ERROR` rule hit that used to count as medium now counts as high and
  fails `sast_scan`. A rule's `security-severity` can raise a bucket.
  Results whose `kind` is not `fail` now count as info.
- A SARIF run whose invocation reports `executionSuccessful: false` is
  `invalid` and no longer satisfies its control.
- An open result in a `secrets_scan` fails it, whatever its level, unless
  its SARIF `kind` is `pass`, `notApplicable` or `informational`. This
  covers secret scanner SARIF (Gitleaks and others). Any finding of the
  secret class in a native Trivy JSON report fails it too. The finding
  counts keep the scanner's level.
- Checkov, KICS, tfsec and Terrascan SARIF is `iac_scan` instead of
  `sast_scan`. tfsec is matched by the driver name it writes, `defsec`. A
  release that relied on one of these alone for SSDF-PW.7 now shows that
  control as missing; add a SAST scanner. Their evidence ids start with
  `iac-` instead of `sast-`.
- SARIF results with only `accepted` (or status-less) suppressions, such
  as `# nosemgrep` lines, are no longer counted as findings. The number
  is recorded in `metadata.suppressed_count` and named in the summary.
- A SARIF run with no `results` array, or with error-level tool
  notifications, is recorded at `low` confidence with a warning on the
  console and in NDJSON logs; its status does not change.
- JUnit counts are the larger of each suite attribute and the matching
  `<testcase>` elements, and negative attributes read as 0. A report
  whose suite omits `failures` but holds a failing test case now fails
  `test_result`.
- OSV-Scanner `groups` are honoured: aliases of one issue count as one
  finding, so `total_findings` can go down. CVE ids are unchanged. A group
  whose members carry no usable severity takes the group's `max_severity`,
  so a finding that used to count as medium can now count as high or
  critical and fail `sca_scan`.
- A clean native Trivy report, which has no `Results` key, is recognised
  instead of being listed as matching no parser. It still produces no
  evidence.

### OSCAL export

- Controls in the OSCAL Catalog that `sdlc-evidence oscal` writes no longer
  carry a `uuid`. The OSCAL 1.1.2 catalog schema does not allow one on a
  control, so strict validators rejected every catalog the command wrote.
  Identify a control by its `id`, or by the `control_id` property, which hold
  the same values as before. The catalog's own `uuid` and the Assessment
  Results export are unchanged.

### Opt-in catalogs and profiles

Opt-in catalogs and profiles follow their upstream sources. The default
catalog (`catalog.yaml`) and runs without `--profile` are unchanged, so their
bundles and structural digests stay the same.

- **`catalog-ssdf-1.2.yaml`**: adds `SSDF-PS.4` (recommended `test_result` and
  `rollback_plan`) and `SSDF-PO.6` (recommended `generic_attestation`), the two
  practices the SSDF 1.2 initial public draft adds. A release that was `ready`
  under this catalog is `conditional` until it supplies those types, so
  `--fail-on conditional` exits 1 for it. Neither control can make a release
  `not_ready`. The `SSDF-PS.3` and `SSDF-PW.6` descriptions now say what the
  draft changes and what is this project's policy; their evidence rules are
  unchanged. `catalog.sha256` changes.
- **`catalog-osps-baseline.yaml`**: re-pinned from v2025-02-25 to OSPS Baseline
  v2026.08.28. Adds `OSPS-SA-03.02` (recommended `threat_model`) and
  `OSPS-BR-02.01` (recommended `artifact_attestation`), with the same verdict
  effect as above. `OSPS-QA-07.01` now asks for a non-author human approval.
  Code-review evidence cannot show that an approver is a person, so the
  control also recommends a `generic_attestation` in which a reviewer states
  that at least one approver is a person. Without it the control is `partial`
  (it was `met` when `code_review` and `pr_metadata` were both supplied), which
  makes the release `conditional`, never `not_ready`. `catalog.sha256` changes.
- **GitHub pull request evidence** (`run --pull-request`): when an
  approval on the head commit comes from a GitHub App bot account, the
  `code_review` record gets `metadata.bot_approvals` with the count and the
  run logs a warning, on the console and as a JSON log event. The approval
  still counts, so the evidence status and every verdict under the default
  catalog are unchanged. A record with no bot approval has no such key and
  keeps its digest. Machine user accounts are ordinary user accounts and are
  not detected.
- **`catalog-fedramp-cr26.yaml` and `--profile fedramp-20x`**: the CR26 pin
  moves from 2026.10.05.01 to 2026.10.13.01 (commit `a89d7847`).
  `metadata.fedramp.ruleset_version`, `metadata.fedramp.ruleset_commit`, the
  catalog descriptions and `catalog.sha256` change; evidence rules and verdicts
  do not. `--fedramp-class D` now logs a warning, on the console and as a JSON
  log event, that 20x Class D certifications are still being developed; the
  exit code and the bundle do not change.
- **`--profile cra-2026`**: `metadata.cra.srp_glossary_version` is `1.5` and
  `srp_glossary_date` is `2026-10-15` (were `1.4` and `2026-10-01`). The
  required SRP fields per stage are unchanged.
- **CRA context**: a new optional field, `operator_role` (`manufacturer` or
  `open_source_steward`). A steward context uses 11 December 2027 as the start
  of reporting obligations and cites Article 24(3). A steward incident context
  names the Article 24(3) condition (the incident affects systems the steward
  provides for development) in `metadata.cra.incident_scope` with status
  `not_assessed`; the profile does not decide it. See
  [the profile page](evidence-profile-migration.md#cra-operator-context). A
  context without `operator_role` gives the same metadata and the same
  `canonical_context_sha256` as before. Collector 4.2.0 and earlier reject a
  context file that contains the field.
- Bundles produced with these catalogs or profiles get new structural digests.
  Re-pin `verify --expected` after regenerating them.

### CLI help text

Only the `--help` output changes. Arguments, options, exit codes and outputs
are the same.

- The usage line of every command that takes a positional argument names it
  explicitly: `BUNDLE_PATH` for `verify`, `enrich`, `vex`, `statement`, `guac`
  and `sarif`, `BEFORE AFTER` for `compare`, `PATHS...` for
  `exceptions validate` and `DIRECTORY` for `exceptions list`. With Typer 0.27
  the usage line used to show the lower-case parameter name in braces
  (`{bundle_path}`); it now shows `{BUNDLE_PATH}`, where the braces are how
  Typer 0.27 marks a required argument. Update any test or wrapper that
  matches the help text.
- `bundle --help` says that `bundle` is a partial alias of `evaluate` and
  names the options it does not accept.
- `run --help` describes `--exceptions-dir` as repeatable and `--catalog` as
  "a path, or the bare name of a bundled catalog", as `evaluate --help`
  already did.
- `statement --help` describes the `witness` variant as a
  `witness.dev`-namespaced predicate URI that has not been tested with
  `witness verify`.

### summary.html and console colours

- `summary.html` has a new layout and the colours of the project page. It
  follows the system theme (dark or light) and always prints light. It still
  loads nothing from the network, and `bundle.json`, `report.md`, the
  structural digest, verdicts and exit codes do not change.
- `summary.html` now shows the release tag, the full commit, the artifact
  digest, the pipeline run and the build id. A script that parses the page
  should read `bundle.json` instead: the markup and class names changed, and
  the `status-<verdict>` class appears once, on the verdict panel only.
- Console colours changed. On a terminal with 256 colours or more the verdict
  is a badge and the status words use the project page hues. A 16-colour
  terminal (a CI log with `FORCE_COLOR`) keeps the named ANSI colours, with
  the verdict now coloured too. On any colour terminal numbers and paths are
  no longer highlighted. With `NO_COLOR` set, or when the output is a
  pipe or a file, the bytes are the same as before. Texts and exit codes are
  unchanged.

### CLI output redesign

The new layout appears only on an interactive colour terminal. With
`NO_COLOR` or `TERM=dumb` set, or when the output goes to a pipe or a file,
`run`, `compare` and `doctor` print the same tables as before, byte for byte.
`--json-logs` events, `compare --format json`, `doctor --json`, `bundle.json`
and exit codes do not change. `FORCE_COLOR` makes Rich treat the output as a
terminal, so a CI log with it set gets the new layout; parse `bundle.json` or
the JSON outputs rather than the terminal text.

- `run` starts with the verdict, the application, the release and the short
  commit, then the meaning of the verdict. Coverage and evidence strength are
  bars with their number; the strength line says how many controls rest on
  tool output and how many on hand-written attestations. Missing critical and
  high evidence is listed one item per line with its control and evidence
  type, followed by the next step, the files written (`summary.html` first)
  and the exit code. Collection warnings now print before this block.
- `compare` starts with the verdict before and after and the direction of the
  change, then the score deltas, the number of improved, regressed and
  unchanged controls, and one line per control that moved. Unchanged
  controls are folded into a single line.
- `doctor` separates required checks from optional ones. An optional token or
  tool that is not set shows a dash instead of a green mark, and the last
  line says how many optional items are not set.
- On the legacy Windows console, or when the output encoding is not UTF-8,
  the bars, marks and arrows are printed as ASCII: `#` and `.` for the bars,
  `+` and `x` for met and failed, `-` for a dash or a separator dot, `->` for
  an arrow, and `^` and `v` for up and down.

### Docs site redesign

- The site navigation is grouped by task in tabs: Start, Integrate,
  Understand the output, Operate, Maturity and Architecture decisions. Every
  page keeps its URL, so existing links and bookmarks still work.
- The site follows the system theme by default. The header toggle switches
  to light, then dark, then back to the system theme.
- The home page is new: the install command, one card per way to run the
  collector, the three verdicts with their exit codes, and links grouped by
  task. The signature verification steps stay on the home page, at the same
  `#verifying-signatures` anchor. The table of where each surface lives was
  removed: [Getting started](getting-started.md) and the signature steps
  cover the same surfaces.

### GitPage redesign

- The project page hero puts the text on the left and the 3D globe on the
  right, in its own box, so the globe is never behind text or buttons. "Get
  started" opens the getting-started guide in these docs. The
  `pip install` command is plain text you can select and copy without
  JavaScript; a Copy button appears when JavaScript runs.
- A sample release card over the globe shows the verdict, coverage, evidence
  strength and evidence count of the sample release, with a link to its
  evidence summary. The page labels `confidence_score` as "Evidence
  strength"; the field in `bundle.json` keeps its name.
- Every number on the page still comes from the CLI when the site is built.
  The control count in the new Collect, Evaluate, Prove row is one more of
  those facts, so a build whose page disagrees with the CLI still fails.
  Nothing in the CLI, `bundle.json`, verdicts or exit codes changes.

### report.md redesign

- `report.md` opens with the decision. The title names the application and
  release, a quote under it gives the verdict word, the literal status and
  what it means, and a one-row table shows evidence coverage, evidence
  strength (the `confidence_score` field, renamed on the page only) and the
  control counts. A risk-weighted verdict and a custom catalog are noted in
  the same quote.
- `## What to produce (N gaps)` lists the gaps, most critical first, with
  the control, its name and the missing evidence type. The description and
  remediation hint of each gap moved into a collapsed block under the table.
  `## Controls (N)` lists the controls most critical first; within one
  criticality the order of `bundle.json` is kept.
- The evidence inventory, the record of application, release, catalog and
  bundle, and the per-control rationales (now with the framework) moved into
  collapsed `<details>` blocks at the end. Every value the report showed
  before is still there.
- Sections that a script may have looked for are gone: `## Verdict`,
  `## Application`, `## Release`, `## Control catalog`,
  `## Control evaluations`, `## Gaps` and `## Evidence inventory`, and the
  `**Release status:**` bullet. Read `bundle.json` for anything a program
  consumes; `bundle.json`, the structural digest, verdicts and exit codes do
  not change.

### summary.html redesign

- A bar stays at the top of the page with the application, the release, the
  verdict and links to each section with its count. The verdict panel shows
  why and the next step beside three measures: evidence coverage, evidence
  strength and the controls by status.
- "Evidence strength" is the new label of the `confidence_score` value. The
  field in `bundle.json` keeps its name and its value; the page now says how
  many controls the score averages and how many of them are high, medium or
  low.
- A new "Controls at a glance" map shows one tile per control, most critical
  first, each linking to its row. The control table uses the same order.
- Gaps are grouped by criticality, each group says what it weighs on the
  verdict, and each gap shows what to produce. The full gap description
  stays in `bundle.json` and `report.md`.
- The evidence inventory shows the source kind and the finding counts of
  each record instead of the subject reference, which stays in
  `bundle.json` and `report.md`.
- The release record lists the provenance values that were recorded and
  names the ones that were not, with the `run` option that records each.
- Tables become labelled cards on narrow screens. The page still loads
  nothing from the network, prints light with a page header and page
  numbers, and the `status-<verdict>` class still appears once, on the
  verdict panel.

## 4.2.0

Four behaviours change for pipelines that worked on 4.1.x. The sample release
still hashes to `e859f475…`, the structural digest it has had since 4.0.0.

| Change | Effect on an unchanged pipeline | What to do |
|---|---|---|
| Waiver and attestation files refuse unknown keys | A misspelt or custom key used to be dropped. It is now a parse error that names the key. A refused attestation is a collection error, so the control it backed can go missing and the verdict can drop. A refused waiver no longer applies. | Remove the extra key. In an attestation, custom data can move under `metadata`; a waiver has no such field. `exceptions validate` reports waiver files before a release does. |
| `vex --consume` applies a consumed statement only to a product of this release | A supplier statement used to be applied by CVE id alone. A statement that names no product of this release is now skipped, listed in a warning, and counted in `skipped` on the `vex_emitted` event. | Pass your release's purl, CPE, CycloneDX ref or CSAF product id with `--product` (repeatable). The bundle's own `pkg:generic` id always counts. Matching rules: [limitations §16](limitations.md). |
| `run` with no evidence source exits `3` | `run` with no input directory, no `--pull-request` and no `--workflow-run` used to produce a `not_ready` bundle. It now exits `3` and writes no bundle. | Make sure the scan directories exist before `run`, or treat exit `3` as a pipeline error rather than a verdict. |
| `exceptions list` exits `3` on a bad directory | `exceptions list` used to exit `0` when a file could not be parsed or an exception id was defined twice. It now exits `3`, as `exceptions validate` does. | Fix or remove the file it names. |

Example: apply a supplier's OpenVEX to the release `pkg:pypi/requests@2.30.0`
component instead of letting it be skipped.

```bash
sdlc-evidence vex output/bundle.json --consume supplier.vex.json \
  --product pkg:pypi/requests@2.30.0
```

## 4.0.0

The bundle schema stays at 2.1.0 and bundles generated before 4.0.0 keep
verifying against their own pins. New SBOM metadata and catalog descriptions
change newly generated structural digests (the sample moves to
`e859f47511065d3119c73b47b7290aef552fdbfdf9d7b4fc3711cfff8e5fb729`), so review
and pin a new digest when you regenerate evidence. `run` gains
`--cra-context` for `--profile cra-2026` and `--fedramp-class` for
`--profile fedramp-20x`. Details and limits are in
[evidence profile migration](evidence-profile-migration.md).

## 3.0.0

These changes are observable to existing callers. The first two change exit
codes and rationale text; the rest change the bundle schema, the `collect`
output, the API defaults and how an empty catalog is handled.

**1. Input errors now exit `3` everywhere (was `2` on five commands).**

`vex`, `guac`, `statement`, `enrich` and `oscal` returned `2` for a missing or
malformed bundle — indistinguishable from a `not_ready` release — while
`verify`, `compare` and `evaluate` already returned `3` for the identical
input. A CI wrapper needed a per-subcommand table to tell the two apart.

```bash
# before: had to know which subcommand you were calling
if [ $code -eq 2 ]; then ... fi   # not_ready? or a broken file? depends

# after: the code alone is enough
case $code in
  0) echo "ready" ;;
  1) echo "conditional" ;;
  2) echo "not_ready" ;;
  3) echo "the command could not run — no bundle was produced" ;;
esac
```

If you branch on `2` after `vex`/`guac`/`statement`/`enrich`/`oscal`, switch to
`3`. If you branch on non-zero, nothing changes.

**2. Control rationales are no longer Python `repr`.**

`control_evaluations[*].rationale` rendered lists through Python's `repr`:

```diff
- Control SSDF-PW.7 is met by evidence ['sast-cfcf7a634b32'].
+ Control SSDF-PW.7 is met by evidence sast-cfcf7a634b32.
```

The field is free text and the verdict is unchanged, but `rationale` is inside
the structural hash and inside the in-toto predicate. **Any `verify --expected`
pin recorded against a 2.x bundle will no longer match**, and a re-signed
statement over the same inputs carries a different `subject.digest.sha256`.

Regenerate pins with:

```bash
sdlc-evidence verify path/to/bundle.json
```

Bundles produced by 2.x are still readable by 3.0.0 — only newly produced ones
hash differently.

**3. The bundle schema moves from `1.0.0` to `2.1.0`.**

`collection_errors` (2.0.0) lists the inputs that could not be read and is
omitted when there are none. `catalog` (2.1.0) names the control catalog behind
the verdict and is always present, so a validator pinned to the `1.0.0` schema
rejects every new bundle. Validate against the published schema, read
`collection_errors` with a default, and regenerate `verify --expected` pins,
since `bundle_version` is part of the structural hash.

**4. `collect --output` writes an object instead of a list.**

```json
{"evidence": [...], "collection_errors": [...]}
```

Read `payload["evidence"]`. `evaluate --evidence` accepts both shapes, so files
written by 2.x still work.

**5. Usage errors exit `3`.**

An unknown flag, a missing required option or a rejected value used to exit
`2`, the `not_ready` code. They exit `3` now, like every other input error.

**6. The API serves `/docs` and `/openapi.json` only on request.**

Set `SDLC_EVIDENCE_API_DOCS=1`, or pass `expose_docs=True` when embedding the
app, to serve them.

**7. A catalog with no controls is refused.**

`controls: []` used to evaluate to `ready` because nothing was checked; it now
exits `3`. A `--catalog` name that is not found on disk still falls back to the
bundled catalog of the same name. With a `.yaml` name, which could be a local
file you meant, the run prints a warning saying so; the name without the
extension (`catalog-ssdf-1.2`) selects the bundled catalog without one, unless a
file of that name with `.yaml` sits in the working directory.
