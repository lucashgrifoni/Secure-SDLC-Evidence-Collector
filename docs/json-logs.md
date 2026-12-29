# JSON logs event reference

`sdlc-evidence --json-logs <command>`, or `SDLC_JSON_LOGS=1` in the
environment, turns stdout into NDJSON: one JSON object per line, each with an
`event` field. This page lists every event the CLI
emits, the command that emits it and its payload keys. A unit test reads this
table and fails when the code emits an event that is missing here, or when the
table lists an event the code no longer emits.

The exit code stays the primary gate signal (see
[Exit codes](cli-reference.md#exit-codes)).
Use the events for the detail behind it: the verdict and counts of a run, the
path of every collection error, the file a command wrote. Changes to event
names or keys are recorded in [upgrading](upgrading.md).

Keys are sorted alphabetically in each line. A key listed below may be absent
or `null` where the text says so. Control characters, and the first character of
what a CI runner would execute inside a line (`##[error]`, `##vso[...]`), are
written as `\uXXXX`, so a JSON parser gives back the text as it was.

## Every command

| Event | Emitted by | When | Payload keys |
|---|---|---|---|
| `version` | `--version` | Version requested | `version` |
| `command_failed` | any command | Usage error (unknown option, missing required option, rejected value), a missing required dependency, or any failure without a command-specific event below. Exits `3`. | `reason`, `error_type` (the exception class, for example `NoSuchOption`, `MissingParameter` or `ModuleNotFoundError`) |
| `log` | any command | A log record. Written to **stderr**, not stdout, so stdout keeps only the events below. | `level`, `logger`, `message` |

## Building a bundle: `run`, `collect`, `evaluate`, `bundle`

| Event | Emitted by | When | Payload keys |
|---|---|---|---|
| `bundle_built` | `run`, `evaluate`, `bundle` | The bundle was written. This is the gate result. | `bundle_id`, `release_status`, `coverage`, `confidence`, `controls_met`, `controls_partial`, `controls_missing`, `controls_waived`, `controls_not_applicable`, `evidence_count`, `collection_error_count`, `missing_critical_evidence`, `risk_rationale`, `catalog` (file name), `catalog_origin` (`builtin` or `custom`), `bundle_json`, `report_md`, `summary_html` |
| `collection_error` | `run`, `evaluate`, `bundle`, `collect` | One line per entry in the bundle's `collection_errors` (or, for `collect`, in the evidence file): a missing directory, an unreadable or refused file, a part of a file that gave no evidence | `path`, `reason` |
| `artifact_ignored` | `run`, `collect`, `evaluate` | A file in an input directory matched no parser. `evaluate` repeats the ones `collect` found. In `--attestations-dir` and `--exceptions-dir` that is any file but a README that is not `.yaml`, `.yml` or `.json` | `path` |
| `evidence_commit_mismatch` | `run`, `collect`, `evaluate` | A file says it was made for another commit. One line per file | `path`, `declared_commits`, `release_commit` |
| `absolute_path_recorded` | `run`, `collect`, `evaluate` | The output records full local paths because `--artifact-root` was not given | `count`, `example` |
| `waiver_warning` | `run`, `evaluate` | A waiver to check. It waived a control of this release and covers every application and release or lasts more than 92 days, or it is in force for this release and names a control the catalog does not have. The verdict does not change. | `exception_id`, `control_id`, `warnings` (one text for each reason) |
| `artifact_root_mismatch` | `run`, `collect`, `evaluate` | `--artifact-root` does not exist or does not contain an input directory, so absolute paths stay in the output | `artifact_root`, `root_exists`, `outside` |
| `evidence_collected` | `collect` | The evidence file was written | `evidence_count`, `output`, `sha256` (of that file) |
| `artifacts_checked` | `evaluate` | `--verify-artifacts` was given. Each file that does not match is also a `collection_error`. | `evidence_count`, `mismatch_count` (files), `not_checked` (ids of the records with no file or no SHA-256 to compare) |
| `no_evidence_source` | `collect` | `collect` was given no input directory, so the evidence file is empty. Exits `0` | `reason` |
| `run_failed` | `run` | `run` could not produce a bundle, for example no evidence source or no input directory that exists, or `--strict-inputs` found an input that is not evidence for the release. Exits `3`. | `reason` |
| `collect_failed` | `collect` | `--strict-inputs` found an input that is not evidence for the release, or no input directory was given. Exits `3`. | `reason` |
| `evaluate_failed` | `evaluate`, `bundle` | The evidence file is a directory, could not be read or validated, or holds two different records under one evidence id, or `--strict-inputs` found an input that is not evidence for the release. Exits `3`. | `reason`; `evidence` (the path as given) and `error_type` when the evidence file is the cause |

## Exports from a bundle

Every command that reads a bundle reports a bundle it cannot use with the same
keys, called *load failure* below: `bundle` (the path as given), `error_type`
and `reason`. `error_type` is `ValidationError` when the file is JSON that does
not match the bundle schema, and the class of the read error otherwise, for
example `FileNotFoundError` or `JSONDecodeError`.

| Event | Emitted by | When | Payload keys |
|---|---|---|---|
| `vex_emitted` | `vex` | The OpenVEX document was written | `bundle`, `output`, `statements`, `consumed`, `applied`, `skipped`, `rejected`, `policy`; `warnings` when the author is the collector |
| `vex_failed` | `vex` | Exits `3`. Load failure, or a `--consume` source disagrees with the bundle under `--policy fail` (no file is written). | `bundle`, `reason`; `error_type` for a load failure; `policy` for a merge conflict |
| `statement_emitted` | `statement` | The in-toto Statement was written | `bundle`, `statement`, `envelope`, `predicate_type`, `predicate_type_name`; `verification_result` (`PASSED` or `FAILED`) for `vsa`; `warnings` for the deprecated types `witness` and `slsa-provenance`, and for a VSA of a `conditional` release or one with waived controls |
| `statement_failed` | `statement` | Unknown `--predicate-type`, `--resource-uri` with a type other than `vsa`, a VSA that cannot be written, or load failure. Exits `3`. | `bundle`, `reason`; `error_type` for a load failure |
| `sarif_emitted` | `sarif` | The SARIF file was written | `bundle`, `output`, `results` |
| `sarif_failed` | `sarif` | Load failure. Exits `3`. | `bundle`, `error_type`, `reason` |
| `guac_emitted` | `guac` | The GUAC collector container was written | `bundle`, `output`, `documents` |
| `guac_failed` | `guac` | Load failure. Exits `3`. | `bundle`, `error_type`, `reason` |
| `oscal_emitted` | `oscal` | The OSCAL document was produced | `kind`; `document` when printed to stdout, `output` when written with `--output` |
| `oscal_failed` | `oscal` | `--kind assessment-results` without `--bundle`, load failure, or control ids that collide once rendered as OSCAL. Exits `3`. | `reason`; `bundle` and `error_type` for a load failure |
| `enrich_completed` | `enrich` | The bundle was enriched | `bundle`, `evidence_enriched`, `evidence_with_cves`, `distinct_cves`, `cves_in_kev`, `cves_without_epss`, `epss_feed_date`, `kev_feed_date`, `risk_mode`, `release_status`, `reports_regenerated`, `reports_left_alone` |
| `enrich_skipped` | `enrich` | Neither `--epss-feed` nor `--kev-feed` was given; the bundle is left unchanged | `reason`, `bundle` |
| `enrich_reports_left_alone` | `enrich` | `report.md` or `summary.html` in the output directory belong to the input bundle and were not regenerated; write `--output` to another directory to get new ones | `reason` |
| `enrich_failed` | `enrich` | Load failure, an unknown recorded risk mode, or a feed that could not be used. Exits `3`. | `reason`; `bundle` and `error_type` for a load failure; `bundle` for the risk mode; `feed` and `feed_kind` for a feed |

In `vex_emitted`, `consumed` counts the consumed statements about this release
and `applied` those of them that are in the document. `skipped` counts the
statements about other products, and `rejected` those that cannot be used.

In `enrich_completed`, `distinct_cves`, `cves_in_kev` and `cves_without_epss`
count each CVE once, however many evidence records have it. `cves_without_epss`
is `null` without `--epss-feed`.

## Inspection and comparison

| Event | Emitted by | When | Payload keys |
|---|---|---|---|
| `verify_computed` | `verify` | Digest computed, no `--expected` | `bundle`, `sha256`; `reports` with `--reports`; `inconsistencies` with `--consistency`; `artifacts` with `--artifact-root`; `warnings` when no option asked for a comparison |
| `verify_result` | `verify --expected` | Digest compared with the pin. Exits `2` when `match` is false. | `bundle`, `sha256`, `expected`, `match`; `reports` with `--reports`; `inconsistencies` with `--consistency`; `artifacts` with `--artifact-root` |
| `verify_failed` | `verify` | Load failure, `--expected` is not a 64-character SHA-256, or `--reports` found no report. Exits `3`. | `bundle`, `reason`; `error_type` for a load failure |
| `pack_written` | `pack` | The archive was written | `bundle`, `output`, `sha256` (of the archive), `files`, `left_out`, `not_checked`; `included`, `not_compared` and `warnings` when there are any |
| `pack_failed` | `pack` | Load failure, a file that is missing or changed, two different files with one path, a report of another bundle, a bundle that names no file, a path that cannot be packed, an `--include` that is not the path of a file in the bundle, or a failure to read a file or write the archive. Exits `2` when a file or a report did not match before the archive was started, `3` otherwise. | `bundle`, `reason`; `mismatches` for the files; `error_type` for a failure to load, read or write |
| `bundles_compared` | `compare` | Comparison done. Never fails the build. | `before_bundle_id`, `after_bundle_id`, `before_release_status`, `after_release_status`, `coverage_delta`, `confidence_delta`, `controls`, `catalog`, `epss` |
| `compare_failed` | `compare` | Load failure of either bundle; `bundle` says which. Exits `3`. | `bundle`, `error_type`, `reason` |
| `controls_listed` | `controls` | Catalog printed | `controls` |
| `schema_emitted` | `schema` | Schema produced | `schema` when printed to stdout, `output` when written with `--output` |
| `plugins_listed` | `plugins` | Plugin list printed | `plugins` |
| `doctor_checked` | `doctor` | Health checks ran. `failed` counts the checks that did not pass; the command exits `1` when a required one failed. | `checks`, `failed` |

Each item of `reports` has `file`, `state` (`match`, `mismatch` or
`not_compared`) and `version`, the collector version that the report names or
`null`. A `mismatch` exits `2` and a `not_compared` exits `3`, also when `match`
is true. `inconsistencies` is a list of sentences, empty when the parts of the
bundle agree; any item exits `2`. `artifacts` has `evidence_count`, `mismatches`
(a `path` and a `reason` for each file) and `not_checked` (the ids of the records
that name no file).

In `pack_written`, `files` counts the bundle, its reports and the raw files, not
`pack.json` and `SHA256SUMS`. Each item of `left_out` has `path`, `sha256`, `size`
and `reason`. `included` (files packed with `--include`) and `not_compared` (reports
that this version cannot compare) have `path` and `reason`. `left_out` and `included`
are in `pack.json` too. `mismatches` and `not_checked` are as in `artifacts` above,
and `mismatches` can name a report too.

## Exceptions (waivers)

| Event | Emitted by | When | Payload keys |
|---|---|---|---|
| `exception_validated` | `exceptions validate` | One line per valid file | `path`, `exception`, `in_force`, `scope_evaluated`, `warnings` (as in `waiver_warning`, for the scope and the window) |
| `exception_invalid` | `exceptions validate`, `exceptions list` | A file could not be parsed or failed validation, or (`exceptions validate --catalog`) names a control the catalog does not have. The command exits `3`. | `reason`, `path` |
| `exception_listed` | `exceptions list` | One line per valid exception | `path`, `exception`, `in_force`, `scope_evaluated`, `warnings` |
| `exception_duplicate` | `exceptions list` | An exception id is defined in more than one file. Exits `3`. | `reason`, `path` |
| `exceptions_summary` | `exceptions list` | Totals for the directory | `active`, `not_in_force`, `unparseable`, `duplicate_ids`, `scope_evaluated` |
| `exceptions_failed` | `exceptions list` | The path is not a directory. Exits `3`. | `reason` |

## Telling failures apart

`pack_failed` exits `2` or `3`, as its row says. Every other failure exits `3`, so
read the event when the reason matters. For example, `vex --policy fail` and an
unreadable bundle both exit `3` with `vex_failed`. The conflict carries a `policy` key
and a reason that starts with `VEX merge conflict:`; the unreadable bundle carries
`error_type` instead.

## Repeated keys

JSON does not say which value of a repeated key counts. Every command reads the
last one, as the structural digest does, and logs a warning that names the key
(a `log` event on stderr) when a bundle or an evidence file repeats a key inside
one object. A reader that takes the first value would see something else in that
file, so look at it before trusting a matching digest.
